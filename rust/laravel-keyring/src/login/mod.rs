//! Signing in, as a pipeline of steps in Keyring's own code that ends in
//! `Auth::login`.
//!
//! Laravel for Rust's `Auth::login` signs the user in at once, with no hook
//! before it, so Keyring decides everything first: the rate limits, the
//! password, and whether the policy wants another factor. Only an
//! [`Outcome::Authenticated`] reaches [`complete`], the one place a browser
//! becomes signed in. An [`Outcome::Challenge`] becomes an attempt in the
//! session, a pending login, which the challenge step ([`challenge`])
//! carries on.

pub(crate) mod attempts;
pub(crate) mod authenticators;
pub(crate) mod cbor;
pub(crate) mod challenge;
pub(crate) mod confirming;
pub(crate) mod ed_dsa;
pub(crate) mod email_sign_in;
pub(crate) mod factor;
pub(crate) mod key_factors;
pub(crate) mod keyring;
pub(crate) mod ml_dsa;
pub(crate) mod passkeys;
pub mod recovery;
pub(crate) mod registration;
pub(crate) mod requirement;
pub(crate) mod throttle;
pub(crate) mod totp;

use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::hash::Password;
use laravel::http::{Request, header};
use laravel::session::Session;

pub(crate) use self::attempts::Purpose;
pub(crate) use self::confirming::{Confirming, Confirms};
pub(crate) use self::factor::{Categories, Category, Factor, Proof, assurance};
#[cfg(feature = "testing")]
pub use self::passkeys::PasskeyRecord;
pub(crate) use self::passkeys::check_origins;
pub use self::recovery::RecoveryCodes;
pub use self::requirement::Requirement;
pub use self::throttle::clear_account;
use self::throttle::{Check, Throttled};
pub(crate) use self::totp::check_window;
use crate::account::Account;
use crate::config::KeyringConfig;
use crate::devices;
use crate::events;
use crate::sessions::{self, EndReason, Started};
use crate::user::IntegerId;

/// What a sign-in form sent, once validated.
#[derive(Debug)]
pub(crate) struct Credentials {
    /// The username, normalised with [`normalise_username`].
    pub username: String,
    pub password: Password,
    /// Whether "remember me" was ticked, which the policy is shown.
    pub remember: bool,
}

impl Credentials {
    pub fn new(username: &str, password: &str) -> Self {
        Self {
            remember: false,
            username: normalise_username(username),
            // As the PHP package checks one: in NFC, and never passing on
            // the start of one bcrypt would cut short.
            password: crate::passwords::rules::for_verifying(password, None).into(),
        }
    }
}

/// Usernames are matched without regard to case or the spaces around them,
/// as the PHP package matches them, so `Taylor@Example.com ` is the account
/// `taylor@example.com`, unless the application normalises them its own way
/// ([`normalize_usernames_using`](crate::KeyringServiceProvider::normalize_usernames_using)).
/// The user provider then finds that exact name.
pub(crate) fn normalise_username(username: &str) -> String {
    let normalizer = laravel::context::Context::current().and_then(|_| {
        laravel::config()
            .get::<UsernameNormalizer>()
            .map(|own| Arc::clone(&own.0))
    });

    match normalizer {
        Some(normalize) => normalize(username),
        None => username.trim().to_lowercase(),
    }
}

/// A typed username as Keyring stores and looks it up, as the PHP package's
/// `Keyring::normalizeUsername()`: trimmed and lowercased, unless the
/// application normalises them its own way with
/// [`normalize_usernames_using`](crate::KeyringServiceProvider::normalize_usernames_using).
/// For a flow of the application's own that should find users as Keyring
/// does.
pub fn normalize_username(username: &str) -> String {
    normalise_username(username)
}

/// The application's own way of normalising usernames, kept as a config
/// section the provider sets.
pub(crate) struct UsernameNormalizer(pub(crate) Arc<dyn Fn(&str) -> String + Send + Sync>);

/// Codes as the user typed them, without the spaces and dashes they're
/// shown or pasted with, as the PHP package's `normalizeCode()` strips them.
pub(crate) fn normalise_code(code: &str) -> String {
    code.chars()
        .filter(|character| !character.is_whitespace() && *character != '-')
        .collect()
}

/// Where a sign in got to.
#[derive(Debug)]
pub(crate) enum Outcome<U> {
    /// The user proved enough: sign them in, with what they proved.
    Authenticated { user: U, proved: Vec<Proof> },
    /// The user proved their first factor, and the policy asks for more:
    /// the caller keeps it as an attempt for the challenge step, with what
    /// the steps after the proof made of it, the requirement among it.
    Challenge {
        user: U,
        proved: Vec<Proof>,
        passed: Box<Passed>,
    },
    /// Nobody is signed in.
    Refused(Refusal),
}

impl<U> Outcome<U> {
    /// Signed in when what was proved meets the requirement, and otherwise
    /// on to the challenge step.
    pub(crate) fn of(user: U, proved: Vec<Proof>, passed: Passed) -> Self {
        if passed.requirement().is_met_by(&proved) {
            Self::Authenticated { user, proved }
        } else {
            Self::Challenge {
                user,
                proved,
                passed: Box::new(passed),
            }
        }
    }
}

/// Why a sign in was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// The username and password don't match an account. A wrong password
    /// and a name nobody has are refused alike.
    Credentials,
    /// Too many attempts for the account, the name or the address. The next
    /// is allowed after this long.
    Throttled(Duration),
    /// Too many failures in a row, or a lock that's held: waiting won't end
    /// it, a password reset will.
    Locked,
    /// Too many failures in a row on a second factor: waiting won't end it,
    /// signing in another way and setting it up again will.
    FactorLocked,
}

impl Refusal {
    /// The status the refusal answers with.
    pub fn status(&self) -> u16 {
        match self {
            Self::Credentials => 422,
            Self::Throttled(_) | Self::Locked | Self::FactorLocked => 429,
        }
    }

    /// Why, as its JSON says.
    pub(crate) fn reason(&self) -> crate::http::RefusalReason {
        match self {
            Self::Credentials => crate::http::RefusalReason::InvalidCredentials,
            Self::Throttled(_) => crate::http::RefusalReason::Throttled,
            Self::Locked => crate::http::RefusalReason::AccountLocked,
            Self::FactorLocked => crate::http::RefusalReason::FactorLocked,
        }
    }

    /// The message on the username field.
    pub fn message(&self) -> String {
        match self {
            Self::Credentials => "These credentials do not match our records.".to_owned(),
            Self::Throttled(wait) => {
                let seconds = wait.as_millis().div_ceil(1000).max(1);
                let unit = if seconds == 1 { "second" } else { "seconds" };
                format!("Too many login attempts. Please try again in {seconds} {unit}.")
            }
            Self::Locked => {
                "Too many failed attempts. Reset your password to sign in again.".to_owned()
            }
            Self::FactorLocked => {
                "Too many failed attempts. Sign in another way, then remove this \
                sign-in method and add it again."
                    .to_owned()
            }
        }
    }

    /// The refusal for a lockout, as the PHP package's
    /// `Throttle::lockedOut()` words it: a lock that lifts by itself says how
    /// long it has left, and one past `longest_lock` says what ends it.
    fn locked_out(retry_after: Option<u64>, config: &KeyringConfig) -> Self {
        Self::locked_out_of(&Factor::Password, retry_after, config)
    }

    /// The same for any factor: one that can't start a sign in is set up
    /// again rather than reset.
    pub(crate) fn locked_out_of(
        factor: &Factor,
        retry_after: Option<u64>,
        config: &KeyringConfig,
    ) -> Self {
        match retry_after {
            Some(seconds) if seconds <= config.limits.longest_lock.as_secs() => {
                Self::Throttled(Duration::from_secs(seconds))
            }
            _ if factor.starts_sign_in() => Self::Locked,
            _ => Self::FactorLocked,
        }
    }
}

/// What the steps after a first factor that's right made of a sign in, for
/// its attempt to keep: the attempt as the policy saw it (the browser's
/// device, what the risk signals found and whether they asked for more)
/// and what it has to meet. Only [`after_first_factor`] makes one, so a
/// sign in can't wait for its second factor without having been through
/// them.
#[derive(Debug, Clone)]
pub(crate) struct Passed {
    attempt: crate::policy::Attempt,
    requirement: Requirement,
}

impl Passed {
    /// The attempt as the steps left it.
    pub(crate) fn attempt(&self) -> &crate::policy::Attempt {
        &self.attempt
    }

    /// What the sign in has to meet.
    pub(crate) fn requirement(&self) -> &Requirement {
        &self.requirement
    }

    /// What the signals found, as a stored attempt keeps it.
    pub(crate) fn findings(&self) -> Option<Vec<crate::risk::Finding>> {
        self.attempt.risk.as_ref().map(|risk| risk.findings.clone())
    }
}

/// How running the pipeline steps after a sign-in's first factor went.
#[derive(Debug)]
pub(crate) enum AfterFirst {
    Passed(Box<Passed>),
    Failed,
    LockedOut(Option<u64>),
}

/// The steps between a first factor that's right and completing the sign
/// in, as the PHP package's pipeline runs them after `VerifyFactor`: the
/// device is noted, an account under a risk lock is refused, the signals
/// run once and their answer is carried out, and the policy is asked, with
/// any steps of the application's own among them (see
/// [`crate::pipeline`]). [`AfterFirst::Failed`] refuses the sign in as a
/// wrong answer would, without saying it failed (`FactorFailed`).
/// [`AfterFirst::LockedOut`] locks the attempt out (`429`, `Lockout`) without
/// counting a failure.
///
/// Its work is on the heap: inside a sign in's own future, the steps'
/// would make that too large for a thread's stack.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn after_first_factor<P>(
    request: &Request,
    config: &KeyringConfig,
    user: &P::User,
    proof: &Proof,
    remember: bool,
    authenticators: &[authenticators::Authenticator],
    session: &Session,
) -> laravel::Result<AfterFirst>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    Box::pin(async move {
        let mut attempt = crate::policy::Attempt::unknown(events::Purpose::Login);
        attempt.verifications = vec![events::Verification::from(proof)];
        attempt.remember = remember;

        let context =
            crate::pipeline::Context::new(request, proof.factor.key(), true, attempt, user)?;
        let context =
            match crate::pipeline::run(context, user, authenticators, None, config, Some(session))
                .await?
            {
                crate::pipeline::Outcome::Passed(context) => context,
                crate::pipeline::Outcome::Failed => return Ok(AfterFirst::Failed),
                crate::pipeline::Outcome::LockedOut(retry_after) => {
                    return Ok(AfterFirst::LockedOut(retry_after));
                }
            };

        // Decided by its step, unless that was dangerously taken out and
        // whatever replaced it decided nothing: then the policy is asked as
        // the step would have, rather than the sign in never completing.
        let requirement = context.requirement.clone().unwrap_or_else(|| {
            crate::policy::sign_in(user, &context.attempt, authenticators, config)
        });

        Ok(AfterFirst::Passed(Box::new(Passed {
            attempt: context.attempt,
            requirement,
        })))
    })
    .await
}

/// Run a password sign in up to the point of signing in. Nothing here
/// changes the session: the caller signs the user in with [`complete`] for
/// an [`Outcome::Authenticated`], and answers the others.
///
/// The account's limits are its user's, so the provider finds the user by
/// the name typed before the password is checked, as the PHP package does.
/// `device` is the browser's device token, if it sent one: a browser the
/// account has signed in from counts apart.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn attempt<P>(
    auth: &Auth<P::User>,
    users: &P,
    config: &KeyringConfig,
    credentials: &Credentials,
    request: &Request,
    ip: IpAddr,
    device: Option<&str>,
    session: &Session,
) -> laravel::Result<Outcome<P::User>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    events::dispatch(events::Attempting {
        factor: Factor::Password.key().to_owned(),
        purpose: events::Purpose::Login,
    })
    .await?;

    let found = users.find_for_login(&credentials.username).await?;
    let account = match &found {
        Some(user) => Some(Account::of(user, config)?),
        None => None,
    };
    let known = known_browser(device, account.as_ref()).await?;
    // A name nobody has is looked for too, so it costs what a real one does.
    let cleared = throttle::cleared(
        &account
            .as_ref()
            .map_or_else(|| format!("name:{}", credentials.username), Account::key),
    )
    .await?;
    let limits = throttle::limits_for(
        &config.limits,
        &credentials.username,
        ip,
        account.as_ref(),
        known,
        &cleared,
    );

    // Who the attempt is for: an account the name found that has a
    // password, as the PHP package's `Password::identify()` finds nobody
    // for a blank one. The limits above are the account's either way.
    //
    // Someone who may not sign in here, as an unverified address where
    // registration hides who has an account, is nobody too, as the PHP
    // package's `VerifyFactor::identify()` has it: a right password would
    // tell whoever registered the address that it was free.
    let allowed = match &found {
        Some(user) => crate::verification::allows_sign_in(user, Some(session)).await?,
        None => false,
    };
    // A user the application keeps from having a password
    // (`allow_passwords_when`) is nobody too: the hash is still checked
    // below, so it fails as a wrong one does, in the same time.
    let identified = found.filter(|user| allowed && crate::passwords::has_password(user));
    let attempt = identified
        .as_ref()
        .map(|_| events::Attempt::of(Purpose::Login, &[]));
    let password = events::Authenticator {
        id: None,
        factor: Factor::Password.key().to_owned(),
        name: "Password".to_owned(),
    };

    // A right password a later step refused (a risk lock, or risk denying
    // it), which fails without being a wrong answer.
    let refused = std::sync::atomic::AtomicBool::new(false);

    // The authenticators are looked up within the attempt, so a lookup that
    // fails gives back the failure in a row it counted, as one that throws
    // does in the PHP package's pipeline.
    let verified = throttle::run(
        limits,
        &config.limits,
        &Factor::Password,
        async || {
            // Auth::validate takes as long for a name nobody has as for a wrong
            // password, and the caller's timebox evens out the rest. A test
            // may decide the password itself (see `testing::fake`), for
            // whoever the name identified.
            let checked = match crate::faked::decision(Factor::Password.key()).await {
                Some(passes) => identified.clone().filter(|_| passes),
                None => auth
                    .validate(&credentials.username, &credentials.password)
                    .await?
                    .filter(|user| allowed && crate::passwords::has_password(user)),
            };

            if identified.is_some() {
                crate::faked::record(Factor::Password.key(), checked.is_some()).await;
            }

            let Some(user) = checked else {
                return Ok(Check::Failed);
            };

            // Auth::validate stores a new hash of a password that needs one:
            // the same password, not a change, so a mark on the account
            // follows it ([`unsettled::rehashed`](crate::passwords::unsettled::rehashed)).
            let hash = |user: &P::User| user.auth_password().map(|hash| hash.as_str().to_owned());
            // Only when what was typed is the password `from` is the hash of:
            // a late write that landed meanwhile is a change, not a rehash.
            if let (Some(found), Some(account), Some(to)) = (&identified, &account, hash(&user))
                && let Some(from) = hash(found).filter(|from| *from != to)
                && laravel::hash::check(credentials.password.as_str(), &from).await
                && let Err(error) = crate::passwords::unsettled::rehashed(account, &from, &to).await
            {
                laravel::report(error);
            }

            // Right, said where the PHP package's pipeline says it: before
            // the steps after the proof, which may still refuse the sign in.
            let proof = Proof::new(Factor::Password).proved_now();

            events::dispatch(events::FactorVerified {
                user: user.clone(),
                attempt: events::Attempt::of(Purpose::Login, std::slice::from_ref(&proof)),
                authenticator: password.clone(),
                verification: events::Verification::from(&proof),
            })
            .await?;

            let authenticators = authenticators::load(
                config,
                user.auth_id().to_i64()?,
                crate::passwords::has_password(&user),
            )
            .await?;

            let passed = match after_first_factor::<P>(
                request,
                config,
                &user,
                &proof,
                credentials.remember,
                &authenticators,
                session,
            )
            .await?
            {
                AfterFirst::Passed(passed) => *passed,
                AfterFirst::Failed => {
                    refused.store(true, std::sync::atomic::Ordering::Relaxed);

                    return Ok(Check::Failed);
                }
                AfterFirst::LockedOut(retry_after) => {
                    return Ok(Check::LockedOut(retry_after));
                }
            };

            // One Keyring can't check would be skipped, letting the password
            // alone through, so the sign in is refused instead, as the PHP
            // package's `DetermineRequirement` refuses it.
            if authenticators
                .iter()
                .any(|authenticator| matches!(authenticator.factor, Factor::Other(_)))
            {
                return Err(unavailable(&config.username));
            }

            Ok(Check::Verified((user, proof, passed)))
        },
        async || {
            // Refused after a right password: no wrong answer to say.
            if refused.load(std::sync::atomic::Ordering::Relaxed) {
                return Ok(());
            }

            events::dispatch(events::FactorFailed {
                attempt: attempt.clone(),
                user: identified.clone(),
                authenticator: identified.as_ref().map(|_| password.clone()),
                factor: Factor::Password.key().to_owned(),
                username: Some(credentials.username.clone()),
            })
            .await
        },
        async || match &identified {
            Some(user) => {
                events::dispatch(events::AccountLocked {
                    user: user.clone(),
                    factor: Factor::Password.key().to_owned(),
                })
                .await
            }
            None => Ok(()),
        },
    )
    .await?;

    let (user, proof, passed) = match verified {
        Throttled::Verified(verified) => verified,
        Throttled::Failed => return Ok(Outcome::Refused(Refusal::Credentials)),
        Throttled::LockedOut(retry_after) => {
            return Ok(Outcome::Refused(Refusal::locked_out(retry_after, config)));
        }
    };

    Ok(Outcome::of(user, vec![proof], passed))
}

/// Whether the browser is one the account has signed in from since its
/// browsers were last forgotten, as the PHP package's `Throttle` asks. Its
/// mark is read whether or not there's an account, so a name nobody has
/// costs what a real one does.
pub(crate) async fn known_browser(
    device: Option<&str>,
    account: Option<&Account>,
) -> laravel::Result<bool> {
    let name = account.map_or_else(String::new, Account::key);
    let since = throttle::known_since(&name).await?;

    let Some(account) = account else {
        return Ok(false);
    };

    devices::known(device, account, since).await
}

/// The refusal for a user with an authenticator of a factor Keyring can't
/// check: a 422 on `field`, as the PHP package's `unavailable` message.
pub(crate) fn unavailable(field: &str) -> laravel::Error {
    crate::http::refusal_because(
        crate::http::RefusalReason::Unavailable,
        422,
        laravel::validation::InvalidInput::new().with(
            field,
            "Your account needs a sign-in method that isn't set up. Please contact support.",
        ),
    )
}

/// The time as the tables keep it: whole seconds since the epoch.
pub(crate) fn unix_now() -> i64 {
    laravel::now().timestamp().as_second()
}

/// Where a sign in's record ID is noted for the middleware outside the
/// session, so a sign in whose session then fails to save doesn't leave its
/// record behind. See [`crate::http::EndUnsavedSignIns`].
#[derive(Debug, Clone, Default)]
pub(crate) struct SignInRecord(std::sync::Arc<std::sync::Mutex<Option<String>>>);

impl SignInRecord {
    pub(crate) fn note(&self, id: &str) {
        *self
            .0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = Some(id.to_owned());
    }

    pub(crate) fn take(&self) -> Option<String> {
        self.0
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .take()
    }
}

/// What the user ticked as they signed in: "remember me", and "don't ask
/// again on this device".
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Ticked {
    pub remember: bool,
    pub trust: bool,
}

impl Ticked {
    /// What a form sent, read as Laravel's `boolean()` reads a field.
    pub fn from_input(input: &serde_json::Map<String, serde_json::Value>) -> Self {
        Self {
            remember: boolean(input, "remember"),
            trust: boolean(input, "trust"),
        }
    }
}

/// A field as Laravel's `Request::boolean()` reads it: `true`, `1`, `"1"`,
/// `"true"`, `"on"` and `"yes"` are true, and anything else false.
pub(crate) fn boolean(input: &serde_json::Map<String, serde_json::Value>, field: &str) -> bool {
    match input.get(field) {
        Some(serde_json::Value::Bool(value)) => *value,
        Some(serde_json::Value::Number(number)) => number.as_i64() == Some(1),
        Some(serde_json::Value::String(text)) => {
            matches!(text.to_lowercase().as_str(), "1" | "true" | "on" | "yes")
        }
        _ => false,
    }
}

/// Sign the user in: the one place a browser becomes signed in, for every
/// factor that can finish a sign in. `Auth::login` moves the browser to a
/// new session ID (with Laravel for Rust's remember cookie when the user ticked
/// "remember me"), what was `proved` and when is kept in the session, the
/// browser's device is recorded (and trusted, when the user asked and the
/// sign in earned it), then the session is recorded in Keyring's registry
/// at the level what was proved reaches, and a record the browser was on
/// before ends.
///
/// All of it or none: if anything after `Auth::login` fails, the record is
/// ended and the browser signed out before the error is returned, as the
/// PHP package's `SignIn::complete()` does.
///
/// Once the user is signed in, it dispatches [`Authenticated`](events::Authenticated),
/// and [`NewDeviceSignedIn`](events::NewDeviceSignedIn) for a browser the
/// account hasn't used, and returns the "was this you?" alerts, which it
/// also flashes to the session as `keyring.alerts`, as the PHP package's
/// `SignIn::complete()` does.
///
/// Its work is on the heap so sign-in handlers keep small futures in debug
/// builds.
pub(crate) async fn complete<U>(
    auth: &Auth<U>,
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
    user: &U,
    proved: &[Proof],
    ticked: Ticked,
) -> laravel::Result<Vec<serde_json::Value>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    Box::pin(async move {
        // As the PHP package's `SignIn::complete()`: someone who may not sign in
        // here, whatever they proved, is refused as a wrong password would be.
        if !crate::verification::allows_sign_in(user, Some(session)).await? {
            return Err(crate::http::refused(
                &config.username,
                &Refusal::Credentials,
            ));
        }

        // A reset or change stopped early may have saved since: what the old
        // password started goes before this session starts.
        crate::passwords::unsettled::settle_user(user).await;

        let previous = session.get::<String>(sessions::KEY);
        let assurance = assurance(proved);
        let trust = ticked.trust && earned_trust(user, proved, config);

        let signed_in = Box::pin(async {
            crate::auth_events::in_own_login(auth.login(user).remember(ticked.remember)).await?;
            crate::assurance::reset(session, proved);
            // What the account signed in before saved has no business reaching
            // this one, as the PHP package's `SignIn::complete()` forgets it:
            // where they were going, sign-in methods being added, and the options
            // for proving a change past the freeze.
            crate::http::forget_detours(session);
            crate::enrollment::forget_all(session);
            crate::changes::skips::forget_all(session);
            let account = Account::of(user, config)?;

            // A sign in that proved a second factor gives the browser a new
            // device token, as the PHP package's does.
            let device = devices::sign_in(
                request,
                config,
                &account,
                devices::Proved {
                    second_factor: assurance >= 2,
                    trust,
                    anything: true,
                },
            )
            .await?;

            let now = unix_now();
            let absolute = i64::try_from(config.sessions.absolute.as_secs()).unwrap_or(i64::MAX);

            let id = sessions::start(Started {
                account: &account,
                guard: &config.guard,
                assurance,
                device_id: device.as_ref().map(|device| device.id.clone()),
                ip: config.recorded_ip(request),
                user_agent: request.header(header::USER_AGENT).map(user_agent),
                now,
                expires_at: now.saturating_add(absolute),
                remembered: ticked.remember,
                max: config.sessions.max,
                idle: sessions::Idle::of(config),
            })
            .await?;

            sessions::put_record(session, &id).await;
            crate::remember::bind(session, ticked.remember);

            if let Some(record) = request.extension::<SignInRecord>() {
                record.note(&id);
            }

            // A browser that signs in while it's on a record leaves it, so
            // nothing is left listed with nobody on it.
            if let Some(previous) = previous.filter(|previous| previous != &id) {
                sessions::end(&previous, EndReason::SignedInAgain, now).await?;
            }

            // A password reset or change, an email change or its undo, or a
            // sign-in method taken off the account signs out the sessions
            // registered by then. This one was still being checked, and is only
            // registered now, so it's looked at again, as the PHP package's
            // `SignIn::complete()` does: with the new password or address saved,
            // or a method this sign in proved gone, it ends here.
            let ended = changed_meanwhile(user).await?
                || !attempts::keeps_its_authenticators(proved, account.id, config).await?;

            laravel::Result::Ok((device, account, ended))
        })
        .await;

        let device = match signed_in {
            Ok((_, account, true)) => {
                // The change stopped trusting every device before this one was
                // recorded, so whatever trust it was just given goes too. Signed
                // out whatever happens to that.
                let distrusted = devices::distrust(&account, None).await;
                let signed_out = sign_out_current_device(auth, session, EndReason::LoggedOut).await;
                distrusted?;
                signed_out?;

                return Err(crate::http::refused(
                    &config.username,
                    &Refusal::Credentials,
                ));
            }
            Ok((device, _, false)) => device,
            Err(error) => {
                // Whatever failed may fail again as the record is ended, and the
                // browser is signed out all the same.
                let _ = sign_out_current_device(auth, session, EndReason::LoggedOut).await;

                return Err(error);
            }
        };

        let signed_in_on = device.as_ref().map(|device| events::Device {
            id: device.id.clone(),
            name: device.name.clone(),
            location: device.location.clone(),
        });
        let new = device.as_ref().is_some_and(|device| device.new);

        events::dispatch(events::Authenticated {
            user: user.clone(),
            attempt: events::Attempt::of(Purpose::Login, proved),
            device: signed_in_on.clone(),
        })
        .await?;

        // Signing in from a browser that followed the verification link
        // verifies the address, as the PHP package's listener on `Authenticated`.
        crate::verification::signed_in(user, session).await?;

        // What started it, for the login page's "Last used" hint, as the PHP
        // package's listener on `Authenticated`. It never fails the sign in.
        crate::last_login_method::signed_in(request, config, user, proved).await;

        // "Was this you?" for anything suspicious since they last signed in. A
        // browser the account hasn't used before could be whoever caused them,
        // so they wait for one it has: one the account had already used when
        // they happened.
        let alerts: Vec<serde_json::Value> = if new {
            Vec::new()
        } else {
            crate::security_log::pull_alerts(user, device.and_then(|device| device.created_at))
                .await
                .into_iter()
                .map(|alert| {
                    serde_json::json!({
                        "type": alert.event_type,
                        "factor": alert.factor,
                        "at": alert.created_at.strftime("%Y-%m-%dT%H:%M:%S+00:00").to_string(),
                        "ip": alert.ip,
                    })
                })
                .collect()
        };

        // Flashed for the next page, JSON requests included, as the PHP package
        // flashes them. The JSON answer carries them too.
        session.flash(ALERTS, &alerts);

        if let Some(device) = signed_in_on.filter(|_| new) {
            events::dispatch(events::NewDeviceSignedIn {
                user: user.clone(),
                device,
            })
            .await?;
        }

        Ok(alerts)
    })
    .await
}

/// Whether the user is gone, or their password or address is no longer the
/// one this request loaded and checked, as the PHP package's
/// `SignIn::changedMeanwhile()`. Read after the session is registered: if
/// they're still the same, a change hasn't saved yet, and its sign-out will
/// find this session.
async fn changed_meanwhile<U>(user: &U) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    use subtle::ConstantTimeEq;

    let accounts = crate::impersonation::accounts::<U>().await?;
    let Some(now) = accounts.find(&user.auth_id().to_i64()?.to_string()).await? else {
        return Ok(true);
    };

    let (before, after) = (attempts::credentials(user), attempts::credentials(&now));

    Ok(!bool::from(before.as_bytes().ct_eq(after.as_bytes())))
}

/// Whether the sign in may mark the device trusted, as the PHP package's
/// `SignIn::earnedTrust()`: it proved two categories, and the account's
/// address is verified where email verification is on. Otherwise a second
/// factor enrolled later would be skipped on a device that never proved
/// one.
fn earned_trust<U: Authenticatable>(user: &U, proved: &[Proof], config: &KeyringConfig) -> bool {
    Requirement::aal2().is_met_by(proved)
        && (!config.features.email_verification || crate::notifications::address_proven(user))
}

/// Where a sign in flashes its "was this you?" alerts, as the PHP package's
/// `SignIn::ALERTS`.
pub(crate) const ALERTS: &str = "keyring.alerts";

/// The user agent as the table keeps it: at most 500 characters, as the
/// PHP package's `UserAgent::from()` trims it.
fn user_agent(agent: &str) -> String {
    agent.chars().take(500).collect()
}

/// Sign the browser out: end its record for `reason`, then `Auth::logout`,
/// which forgets the remember cookie, gives the user a new remember token
/// and moves the browser to a new, empty session.
///
/// The browser is signed out whatever happens to the record, as in the PHP
/// package's `SignIn::out()`: a record that can't be ended is returned as
/// the error, never left signed in for the next request to take up.
pub(crate) async fn sign_out<U: Authenticatable>(
    auth: &Auth<U>,
    session: &Session,
    reason: EndReason,
) -> laravel::Result<()> {
    let ended = match session.get::<String>(sessions::KEY) {
        Some(id) => sessions::end(&id, reason, unix_now()).await.map(|_| ()),
        None => Ok(()),
    };
    crate::auth_events::note_record(None).await;

    let logged_out = crate::auth_events::in_own_logout(auth.logout()).await;

    ended.and(logged_out)
}

/// Sign only this browser out: end its record for `reason`, then
/// `Auth::logout_current_device`, which forgets the remember cookie and moves
/// the browser to a new, empty session while leaving the user's remember token
/// alone so their other remembered browsers keep working.
///
/// When the record can't be ended, its "remember me" cookies would still
/// bring it back, so the user gets a new remember token instead, as
/// `Auth::logout` would have given them and as the PHP package's `Logout`
/// listener does for `logoutCurrentDevice()`. Not while impersonating, where
/// the browser's cookies are the impersonator's. The browser is signed out
/// whatever happens to either, and the record's failure is the one returned.
pub(crate) async fn sign_out_current_device<U: Authenticatable>(
    auth: &Auth<U>,
    session: &Session,
    reason: EndReason,
) -> laravel::Result<()> {
    // Boxed, as below, so every sign in's future doesn't carry this one
    // inline: a debug build's ML-DSA-87 passkey sign in ran out of stack
    // with it.
    Box::pin(sign_out_device(auth, session, reason, Owner::SignedIn)).await
}

/// [`sign_out_current_device`], for a login of the application's own that
/// couldn't be recorded. The guard's user is whoever just logged in by then,
/// while the record the session is still on, if it's on one, is of whoever
/// was signed in before. So when that record can't be ended, the remember
/// token that changes is its owner's, looked up from the record, and never
/// that of the user who just logged in: their token brings nothing back.
/// Nobody's changes for a record an impersonator was on.
pub(crate) async fn sign_out_undone_login<U: Authenticatable>(
    auth: &Auth<U>,
    session: &Session,
    reason: EndReason,
) -> laravel::Result<()> {
    Box::pin(sign_out_device(auth, session, reason, Owner::OfRecord)).await
}

/// Whose remember token changes when the record can't be ended.
#[derive(Clone, Copy)]
enum Owner {
    /// The guard's user, who the record belongs to.
    SignedIn,
    /// Whoever the record says it belongs to.
    OfRecord,
}

async fn sign_out_device<U: Authenticatable>(
    auth: &Auth<U>,
    session: &Session,
    reason: EndReason,
    owner: Owner,
) -> laravel::Result<()> {
    let record = session.get::<String>(sessions::KEY);
    let ended = match record.as_deref() {
        Some(id) => sessions::end(id, reason, unix_now()).await.map(|_| ()),
        None => Ok(()),
    };
    crate::auth_events::note_record(None).await;

    if ended.is_err() && !crate::impersonation::active(session) {
        let cycled = async {
            let accounts = crate::impersonation::accounts::<U>().await?;
            let user = match (owner, record.as_deref()) {
                (Owner::SignedIn, _) => auth.user().await?,
                (Owner::OfRecord, Some(id)) => match sessions::find(id).await? {
                    // Not an impersonation's record, which the impersonator
                    // was on: no "remember me" cookie of the user's is
                    // behind it.
                    Some(record) if !record.is_impersonated() => {
                        accounts
                            .load(&record.user_id, Some(&record.user_type))
                            .await?
                    }
                    _ => None,
                },
                (Owner::OfRecord, None) => None,
            };

            match user {
                Some(user) => accounts.cycle_remember_token(user).await,
                None => Ok(()),
            }
        }
        .await;

        if let Err(error) = cycled {
            laravel::report(error);
        }
    }

    let logged_out = crate::auth_events::in_own_logout(auth.logout_current_device()).await;

    ended.and(logged_out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn usernames_are_matched_without_case_or_surrounding_spaces() {
        assert_eq!(
            normalise_username("  Taylor@Example.COM "),
            "taylor@example.com"
        );
    }

    #[test]
    fn credentials_hold_the_normalised_username() {
        assert_eq!(Credentials::new("A@B.TEST", "secret").username, "a@b.test");
    }

    #[test]
    fn wrong_credentials_are_a_422_and_too_many_attempts_a_429() {
        assert_eq!(Refusal::Credentials.status(), 422);
        assert_eq!(Refusal::Throttled(Duration::from_secs(12)).status(), 429);
        assert_eq!(Refusal::Locked.status(), 429);
    }

    #[test]
    fn a_throttled_sign_in_says_how_long_to_wait_in_whole_seconds() {
        let message = Refusal::Throttled(Duration::from_millis(11_200)).message();

        assert_eq!(
            message,
            "Too many login attempts. Please try again in 12 seconds."
        );
    }

    #[test]
    fn a_throttled_sign_in_never_says_to_wait_no_time_at_all() {
        let message = Refusal::Throttled(Duration::ZERO).message();

        assert_eq!(
            message,
            "Too many login attempts. Please try again in 1 second."
        );
    }

    #[test]
    fn a_lock_past_the_longest_says_what_ends_it_rather_than_how_long() {
        let config = KeyringConfig::default();

        assert_eq!(
            Refusal::locked_out(Some(60), &config),
            Refusal::Throttled(Duration::from_secs(60))
        );
        assert_eq!(
            Refusal::locked_out(Some(30 * 24 * 60 * 60), &config),
            Refusal::Locked
        );
        assert_eq!(Refusal::locked_out(None, &config), Refusal::Locked);
    }

    #[test]
    fn user_agents_are_kept_to_500_characters() {
        assert_eq!(user_agent(&"a".repeat(600)).len(), 500);
    }
}
