//! Keyring's events, as the PHP package's `Keyring\Events` has them: one for
//! each thing that happens to an account, dispatched through Laravel for Rust's
//! event system, so an application listens for them as for any event:
//!
//! ```no_run
//! # #[derive(Clone)] struct User;
//! # impl laravel::auth::Authenticatable for User {
//! #     type Id = i64;
//! #     fn auth_id(&self) -> i64 { 1 }
//! #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
//! #     fn remember_token(&self) -> Option<&str> { None }
//! # }
//! use laravel::event::Event;
//! use laravel_keyring::events::Authenticated;
//!
//! async fn note_sign_in(event: Event<Authenticated<User>>) {
//!     // event.user, event.attempt, event.device
//! }
//!
//! laravel::Application::configure().with_events(|events, _| {
//!     events.listen(note_sign_in);
//! });
//! ```
//!
//! Events about a user are generic over the application's user type, the
//! `User` of the provider [`KeyringServiceProvider`](crate::KeyringServiceProvider)
//! was given, so a listener names it: `Event<Authenticated<User>>`.
//!
//! Keyring's own listeners, which write the [security log](crate::security_log)
//! and send the [security emails](crate::notifications), are registered by
//! the provider, ahead of the application's. Keyring dispatches every event
//! whether or not anything listens. A listener of the application's that
//! fails fails the request with its error, as in the PHP package, once the
//! change behind the event is done.
//!
//! None carries a password, code, token or session ID. Where the PHP
//! package's event carries the request, the event here carries what was
//! read from it instead: the factor, and for [`FactorFailed`] the username
//! that was typed.
//!
//! Every event the PHP package dispatches has a type here. The crate README
//! says which are dispatched.

use serde::Serialize;

use crate::login::{Category, Factor, Proof};

/// What an attempt is for, as the PHP package's `Purpose`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Purpose {
    /// Signing in.
    Login,
    /// A signed-in user proving who they are again (step-up).
    Confirm,
}

impl Purpose {
    /// Its name, as the PHP package's `Purpose` values are named.
    pub fn key(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::Confirm => "confirm",
        }
    }
}

impl From<crate::login::Purpose> for Purpose {
    fn from(purpose: crate::login::Purpose) -> Self {
        match purpose {
            crate::login::Purpose::Login => Self::Login,
            crate::login::Purpose::Confirm => Self::Confirm,
        }
    }
}

/// One factor an attempt proved, as the PHP package's `Verification`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Verification {
    /// The factor's key, such as `password` or `totp`.
    pub factor: String,
    /// The authenticator that proved it, by its row's ID, or `None` for a
    /// factor with no row of its own, like the password.
    pub authenticator: Option<String>,
    /// Whether a passkey verified the user itself, with a PIN or biometric.
    pub user_verified: bool,
    /// When Keyring checked it, in seconds since the epoch.
    pub at: i64,
    /// What kinds of factor it proved: `knowledge`, `possession`,
    /// `inherence`, or `address` for a step that isn't a factor, such as an
    /// emailed code. A requirement goes by these; left empty, by what its
    /// factor proves.
    pub categories: Vec<&'static str>,
    /// When the user really proved it, for a sign in at an identity
    /// provider that said when (`auth_time`): `Some(0)` when it should have
    /// said and didn't, `None` when it's `at`.
    pub authenticated_at: Option<i64>,
    /// What an identity provider said of how the user signed in there, its
    /// `amr` and `acr`, which count toward nothing.
    pub provider_amr: Vec<String>,
    pub provider_acr: Option<String>,
    /// Whether it can't be phished: a passkey or security key, as the PHP
    /// package's `Verification::$phishingResistant`.
    pub phishing_resistant: bool,
    /// Whether the key can't leave its device, as the PHP package's
    /// `Verification::$deviceBound`.
    pub device_bound: bool,
    /// Whether the key's maker vouched for it when it was added, as the PHP
    /// package's `Verification::$attested`.
    pub attested: bool,
    /// Whether it signed in without being a factor, an emailed code while
    /// the codes sign in, as the PHP package's `Verification::$signsIn`: a
    /// requirement for one factor takes it as that one.
    pub signs_in: bool,
}

impl Verification {
    /// The `authenticated_at` of a verification whose factor should have
    /// heard when the user proved it and didn't, as the PHP package's
    /// `Verification::UNKNOWN`.
    pub const UNKNOWN: i64 = Proof::UNKNOWN;

    /// A verification for `factor` with every other field at its default.
    pub fn new(factor: impl Into<String>) -> Self {
        Self {
            factor: factor.into(),
            authenticator: None,
            user_verified: false,
            at: 0,
            categories: Vec::new(),
            authenticated_at: None,
            provider_amr: Vec::new(),
            provider_acr: None,
            phishing_resistant: false,
            device_bound: false,
            attested: false,
            signs_in: false,
        }
    }

    /// When the user last proved it, as the PHP package's
    /// `Verification::provedAt()`: `authenticated_at`, unless that's later
    /// than `at`. [`Verification::UNKNOWN`] when that's unknown.
    pub fn proved_at(&self) -> i64 {
        self.at.min(self.authenticated_at.unwrap_or(self.at))
    }

    /// [`proved_at`](Self::proved_at), or `None` when it's unknown, as the
    /// PHP package's `Verification::provedAtIfKnown()`: what to report as
    /// an ID token's `auth_time`.
    pub fn proved_at_if_known(&self) -> Option<i64> {
        Some(self.proved_at()).filter(|at| *at != Self::UNKNOWN)
    }

    /// The proof it stands for, to check against a requirement. What it
    /// proved is its `categories`, as the PHP package's `Requirement` goes
    /// by `Verification::$categories`, so one a session recorded keeps
    /// counting for what it proved then. Left empty, they're what its
    /// factor says, as `Verification::of()` takes the factor's when it's
    /// given none.
    pub(crate) fn proof(&self) -> Proof {
        Proof {
            recorded: (!self.categories.is_empty())
                .then(|| crate::login::Categories::named(&self.categories)),
            authenticator: self.authenticator.clone(),
            user_verified: self.user_verified,
            at: self.at,
            phishing_resistant: self.phishing_resistant,
            device_bound: self.device_bound,
            attested: self.attested,
            authenticated_at: self.authenticated_at,
            provider_amr: self.provider_amr.clone(),
            provider_acr: self.provider_acr.clone(),
            signs_in: self.signs_in,
            ..Proof::new(Factor::from_key(&self.factor))
        }
    }
}

impl From<&Proof> for Verification {
    fn from(proof: &Proof) -> Self {
        Self {
            factor: proof.factor.key().to_owned(),
            authenticator: proof.authenticator.clone(),
            user_verified: proof.user_verified,
            at: proof.at,
            categories: proof
                .categories()
                .iter()
                .map(|category| category.key())
                .collect(),
            authenticated_at: proof.authenticated_at,
            provider_amr: proof.provider_amr.clone(),
            provider_acr: proof.provider_acr.clone(),
            phishing_resistant: proof.phishing_resistant,
            device_bound: proof.device_bound,
            attested: proof.attested,
            signs_in: proof.signs_in,
        }
    }
}

/// A sign in or step-up in progress or done, as the PHP package's `Attempt`
/// is seen by its events: what it's for and what it has proved so far.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Attempt {
    pub purpose: Purpose,
    /// What it has proved, in order: the password first, for a sign in that
    /// started with one.
    pub verifications: Vec<Verification>,
}

impl Attempt {
    pub(crate) fn of(purpose: impl Into<Purpose>, proved: &[Proof]) -> Self {
        Self {
            purpose: purpose.into(),
            verifications: proved.iter().map(Verification::from).collect(),
        }
    }

    /// The factor keys it proved, in order, as the security log keeps them.
    pub fn factors(&self) -> Vec<&str> {
        self.verifications
            .iter()
            .map(|verification| verification.factor.as_str())
            .collect()
    }
}

/// An authenticator, as an event names it. Never its secret.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Authenticator {
    /// The row's ID in `keyring_authenticators`, or `None` for a factor
    /// with no row of its own, like the password.
    pub id: Option<String>,
    /// The factor's key, such as `totp`.
    pub factor: String,
    /// What the user calls it, such as "Authenticator app".
    pub name: String,
}

impl From<&crate::login::authenticators::Authenticator> for Authenticator {
    fn from(authenticator: &crate::login::authenticators::Authenticator) -> Self {
        Self {
            id: (!authenticator.is_virtual()).then(|| authenticator.id.clone()),
            factor: authenticator.factor.key().to_owned(),
            name: authenticator.name.clone(),
        }
    }
}

/// A device in `keyring_devices`, as an event names it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Device {
    /// Its ULID.
    pub id: String,
    /// A readable name for its browser, such as "Firefox on Windows", or
    /// `None` when the user agent names neither a browser nor a platform
    /// Keyring knows.
    pub name: Option<String>,
    /// Where `devices.locator` placed it (`country`, `region`, `city`, and
    /// the coordinates as far as it knew them), or `None` when it didn't.
    pub location: Option<serde_json::Value>,
}

impl Device {
    /// A device event payload with `id` and no name or location.
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            name: None,
            location: None,
        }
    }

    /// How the security log and the emails describe it, as the PHP
    /// package's `Device::description()`: its name, or "Unknown device", and
    /// "near" its city, region or country, whichever the location has first.
    pub fn description(&self) -> String {
        let name = self
            .name
            .clone()
            .unwrap_or_else(|| "Unknown device".to_owned());
        let place = self.location.as_ref().and_then(|location| {
            ["city", "region", "country"]
                .iter()
                .find_map(|key| location.get(key).and_then(serde_json::Value::as_str))
                .filter(|place| !place.is_empty())
        });

        match place {
            Some(place) => format!("{name} near {place}"),
            None => name,
        }
    }
}

/// A factor is about to be checked.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Attempting {
    /// The factor's key.
    pub factor: String,
    pub purpose: Purpose,
}

/// The challenge page showed an authenticator.
#[derive(Clone)]
#[non_exhaustive]
pub struct FactorChallenged<U> {
    pub user: U,
    pub attempt: Attempt,
    pub authenticator: Authenticator,
}

/// A factor's proof was right, at sign in or step-up. When the policy asks
/// for more than one, each fires this: [`Authenticated`] or [`Confirmed`]
/// says the whole attempt is done.
#[derive(Clone)]
#[non_exhaustive]
pub struct FactorVerified<U> {
    pub user: U,
    /// The attempt, with this verification recorded.
    pub attempt: Attempt,
    pub authenticator: Authenticator,
    pub verification: Verification,
}

/// A factor's proof was wrong, or nobody has the account it named.
#[derive(Clone)]
#[non_exhaustive]
pub struct FactorFailed<U> {
    /// The attempt it failed in, or `None` when the user wasn't identified:
    /// a name nobody has, or a passkey nobody added.
    pub attempt: Option<Attempt>,
    /// Who it was for, when they were identified.
    pub user: Option<U>,
    /// The authenticator the answer was checked against, when there was one.
    pub authenticator: Option<Authenticator>,
    /// The factor's key.
    pub factor: String,
    /// The username that was typed, for a factor that asks for one, as the
    /// PHP package puts it on Laravel's `Failed` event. Never the password
    /// or code.
    pub username: Option<String>,
}

impl<U> FactorFailed<U> {
    /// The first step of the sign in this failed in, when it had already
    /// passed: the password, or another proof of the same kind. `None` for
    /// a first step that failed, and outside a sign in.
    pub fn first_factor(&self) -> Option<&Verification> {
        let attempt = self.attempt.as_ref()?;

        if attempt.purpose != Purpose::Login {
            return None;
        }

        attempt
            .verifications
            .iter()
            .find(|verification| verification.categories.contains(&Category::Knowledge.key()))
    }

    /// Whether this was a later step of a sign in whose first step passed,
    /// which suggests someone else can get that far.
    pub fn after_first_factor(&self) -> bool {
        self.first_factor().is_some()
    }

    /// Whether that first step was the password, which suggests the
    /// password is known to someone.
    pub fn after_password(&self) -> bool {
        self.first_factor()
            .is_some_and(|verification| verification.factor == Factor::Password.key())
    }
}

/// Too many attempts were made for a factor, and a limit refused one. It
/// fires for every refused request.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct Lockout {
    /// The factor's key.
    pub factor: String,
    /// Seconds until one would be let through, or `None` when waiting won't
    /// do it: the factor is refused for the account until its failures in
    /// a row are cleared.
    pub retry_after: Option<u64>,
}

/// Failed attempts got a factor that can start a sign in refused for the
/// account, until [`clear_account`](crate::clear_account) clears it: it used
/// up its failures in a row, or `limits.lock_after` held it.
#[derive(Clone)]
#[non_exhaustive]
pub struct AccountLocked<U> {
    pub user: U,
    /// The factor's key.
    pub factor: String,
}

/// A sign in completed and the user was signed in.
#[derive(Clone)]
#[non_exhaustive]
pub struct Authenticated<U> {
    pub user: U,
    pub attempt: Attempt,
    /// The device the browser signed in on.
    pub device: Option<Device>,
}

/// A step-up confirmation completed.
#[derive(Clone)]
#[non_exhaustive]
pub struct Confirmed<U> {
    pub user: U,
    pub attempt: Attempt,
}

/// The user signed out on purpose. A session Keyring ends on its own is
/// [`SessionEnded`].
#[derive(Clone)]
#[non_exhaustive]
pub struct LoggedOut<U> {
    pub user: U,
}

/// Someone signed in from a device the account hasn't used before, or
/// "remember me" brought a session back on one. Keyring emails the user
/// about it when the `new_device` security email is on.
#[derive(Clone)]
#[non_exhaustive]
pub struct NewDeviceSignedIn<U> {
    pub user: U,
    pub device: Device,
}

impl<U> NewDeviceSignedIn<U> {
    /// A new-device event for `user` on `device`.
    pub fn new(user: U, device: Device) -> Self {
        Self { user, device }
    }

    /// A signed "this wasn't me" link that signs the device out, as the PHP
    /// package's `revokeUrl()`: from `APP_URL`, for `devices.report_link_for`
    /// (7 days), or `days`.
    ///
    /// # Errors
    ///
    /// Fails when there's no `APP_KEY` to sign it with.
    pub fn revoke_url(&self, days: Option<u32>) -> laravel::Result<String> {
        crate::devices::revoke_url(
            &self.device.id,
            days,
            laravel::config().section::<crate::KeyringConfig>(),
        )
    }
}

/// "Remember me" signed in a browser the account hasn't used while it was at
/// `devices.limit`, so no device was recorded, and there's no "this wasn't
/// me" link to give.
#[derive(Clone)]
#[non_exhaustive]
pub struct UnrecordedDeviceSignedIn<U> {
    pub user: U,
    /// The session's handle, as the sessions list shows it.
    pub handle: String,
    /// A readable name for the browser.
    pub device: Option<String>,
}

/// A device was signed out. `reported` when the user said it wasn't them,
/// which is a good moment to ask them to change their password.
#[derive(Clone)]
#[non_exhaustive]
pub struct DeviceRevoked<U> {
    pub user: U,
    pub device: Device,
    pub reported: bool,
}

/// Sessions were signed out: "sign out everywhere else", or one ended from
/// the sessions list.
#[derive(Clone)]
#[non_exhaustive]
pub struct SessionsRevoked<U> {
    pub user: U,
    pub count: u64,
}

/// Keyring signed a session out on its own. Signing out on purpose is
/// [`LoggedOut`].
#[derive(Clone)]
#[non_exhaustive]
pub struct SessionEnded<U> {
    pub user: U,
    /// `revoked`, `expired`, `idle`, `other_user`, `reused` (a "remember me"
    /// cookie used twice), `risk` (a risk action, or a risk lock that
    /// refused a "remember me" cookie) or `not_allowed` (an address that
    /// isn't verified, where registration hides who has an account).
    pub reason: String,
}

/// A registered session, as [`RememberMeReused`], [`SessionContested`] and
/// [`SessionResumed`] carry it: the record without its registry IDs, which
/// stay on the server, and the handle the sessions list shows.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RegisteredSession {
    /// The handle, as `GET /user/sessions` names the session.
    pub handle: String,
    pub device_id: Option<String>,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    /// When it signed in, in seconds since the epoch.
    pub authenticated_at: i64,
    pub last_activity_at: i64,
    pub expires_at: i64,
}

/// Two requests holding one session both moved its record, so the session
/// ended for both. `session` is where it had got to by then.
#[derive(Clone)]
#[non_exhaustive]
pub struct SessionContested<U> {
    pub user: U,
    pub session: RegisteredSession,
    pub handle: String,
}

/// A "remember me" cookie was used twice, so the session ended for both
/// browsers holding it. `session` is where it had got to.
#[derive(Clone)]
#[non_exhaustive]
pub struct RememberMeReused<U> {
    pub user: U,
    pub session: RegisteredSession,
    pub handle: String,
}

/// "Remember me" signed a browser back in after its session went unused.
/// `session` is the record it carried on to.
#[derive(Clone)]
#[non_exhaustive]
pub struct SessionResumed<U> {
    pub user: U,
    pub session: RegisteredSession,
    pub handle: String,
}

/// A registered session ended, in any request or command: the PHP
/// package's announcement of each record its registry revoked, which a
/// single sign-on provider uses to sign the user out elsewhere. A record
/// that was replaced isn't announced: its session carried on on the record
/// that replaced it. A listener that fails is reported and stops nothing,
/// and `keyring:sweep` announces the record again later, so a listener may
/// see one more than once.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct RegisteredSessionEnded {
    pub handle: String,
    /// The handle under the current key and each previous one.
    pub handles: Vec<String>,
    pub user_id: String,
    /// The connection and table the ID is unique in, such as `pgsql:users`.
    pub user_type: String,
    pub guard: String,
    pub device_id: Option<String>,
    pub ended_at: i64,
    /// The PHP package's `SessionEndReason` value, such as `logged_out`.
    pub reason: String,
}

/// Every user's sessions ended at once (`keyring:sign-out --all`), in place
/// of a [`RegisteredSessionEnded`] for each. Like those, one whose listener
/// fails goes again from `keyring:sweep`.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct EveryoneSignedOut {
    /// A Unix timestamp: every session that signed in up to it ended.
    pub at: i64,
}

/// An identity provider's account was accepted as the user's link: for a
/// sign in (`login`) or a confirm (`confirm`) once the account it vouched
/// for matched the link, and for a link (`link`) once it was added or
/// brought up to date. It carries everything the provider said, such as how
/// the user signed in there (`identity.amr`, `identity.acr`), which Keyring
/// counts toward nothing.
///
/// It fires as the provider's proof is accepted, before the rest of the
/// sign in: a second factor may still be asked for. An account nobody
/// linked fires nothing. The identity's request holds the state, nonce and
/// PKCE verifier of a request that's spent; a listener that keeps it can
/// call [`Identity::without_secrets`](crate::sso::Identity::without_secrets).
#[derive(Clone)]
#[non_exhaustive]
pub struct ProviderIdentityAccepted<U> {
    pub user: U,
    pub authenticator: Authenticator,
    pub identity: crate::sso::Identity,
    /// `login`, `confirm` or `link`.
    pub purpose: String,
}

/// The user added a sign-in method: confirmed an enrollment of anything but
/// recovery codes.
#[derive(Clone)]
#[non_exhaustive]
pub struct AuthenticatorAdded<U> {
    pub user: U,
    pub authenticator: Authenticator,
}

/// The user removed a sign-in method. A password reset dispatches it too,
/// for each identity provider link it removes.
#[derive(Clone)]
#[non_exhaustive]
pub struct AuthenticatorRemoved<U> {
    pub user: U,
    pub authenticator: Authenticator,
}

/// A sign-in method was kept: removing it would have broken the user's
/// sign-in policy (`last_factor`), or the methods are frozen (`frozen`).
#[derive(Clone)]
#[non_exhaustive]
pub struct AuthenticatorRemovalRefused<U> {
    pub user: U,
    pub authenticator: Authenticator,
    pub reason: String,
}

/// New recovery codes were made, and the old ones stopped working: a set
/// confirmed, or one made with the first extra factor.
#[derive(Clone)]
#[non_exhaustive]
pub struct RecoveryCodesGenerated<U> {
    pub user: U,
    pub authenticator: Authenticator,
}

/// A recovery code was used.
#[derive(Clone)]
#[non_exhaustive]
pub struct RecoveryCodeUsed<U> {
    /// Whose codes they are: the PHP package's `authenticator->user()`.
    pub user: U,
    pub authenticator: Authenticator,
    /// How many codes are left.
    pub remaining: usize,
}

/// A passkey's counter didn't go up, which happens when a key has been
/// copied. The answer was refused.
#[derive(Clone)]
#[non_exhaustive]
pub struct CloneSuspected<U> {
    /// Whose passkey it is: the PHP package's `authenticator->user()`.
    pub user: U,
    pub authenticator: Authenticator,
}

/// A sign in or step-up was refused, right proof and all, because a check
/// that has to run for every verification hadn't: the pipeline was
/// arranged so a request got past it (see [`crate::pipeline`]). A check
/// whose step was dangerously replaced or removed is never asked for.
#[derive(Clone)]
#[non_exhaustive]
pub struct VerificationRefused<U> {
    pub user: U,
    /// The attempt, with this verification recorded.
    pub attempt: Attempt,
    /// The factor's key.
    pub factor: String,
    /// The steps that didn't run, by name, such as `EnsureNotRiskLocked`.
    pub skipped: Vec<String>,
}

/// A sign-in method wasn't added: `invalid`, `not_allowed`, `frozen` or
/// `password`.
#[derive(Clone)]
#[non_exhaustive]
pub struct EnrollmentRefused<U> {
    pub user: U,
    /// The factor's key.
    pub factor: String,
    pub reason: String,
}

/// The user changed their password, with `PUT /user/password`.
#[derive(Clone)]
#[non_exhaustive]
pub struct PasswordChanged<U> {
    pub user: U,
}

/// The user removed their password, with `DELETE /user/password`, or the
/// application took it away with
/// [`force_remove_password`](crate::force_remove_password).
#[derive(Clone)]
#[non_exhaustive]
pub struct PasswordRemoved<U> {
    pub user: U,
}

/// The password was kept: removing it would have left the user unable to
/// sign in as their policy requires (`last_factor`), or their sign-in
/// methods are frozen (`frozen`).
#[derive(Clone)]
#[non_exhaustive]
pub struct PasswordRemovalRefused<U> {
    pub user: U,
    pub reason: String,
}

/// The password was reset from a reset link. Laravel for Rust has no
/// `PasswordReset` of Laravel's own to dispatch beside it. Made with
/// [`new`](Self::new).
#[derive(Clone)]
#[non_exhaustive]
pub struct PasswordReset<U> {
    pub user: U,
    /// Whether the account still has the address the link went to, so the
    /// reset proves it: not when Keyring says a reset stopped early only
    /// once the account had moved to another address.
    pub(crate) address_proven: bool,
}

impl<U> PasswordReset<U> {
    /// A reset of `user`'s password, from a link sent to the address they
    /// have.
    pub fn new(user: U) -> Self {
        Self {
            user,
            address_proven: true,
        }
    }

    /// A reset whose link went to an address the account no longer has.
    pub(crate) fn unproven(user: U) -> Self {
        Self {
            user,
            address_proven: false,
        }
    }
}

/// A password reset's or change's action was stopped early, at its deadline
/// or because the client went away, so it may still save the new password:
/// Keyring has taken away what a saved password would, and the reset or
/// change failed. `via` is `reset` or `change`. If the password turns out to
/// have changed, [`PasswordReset`] or [`PasswordChanged`] follows once
/// Keyring next loads the user and sees it. The PHP package has no deadline,
/// and no such event.
#[derive(Clone)]
#[non_exhaustive]
pub struct PasswordOutcomeUnknown<U> {
    pub user: U,
    pub via: String,
}

/// A user was held until they choose a new password, with
/// [`require_password_change`](crate::require_password_change), or a lifted
/// hold was put back in force by a reset to the password it was placed over.
#[derive(Clone)]
#[non_exhaustive]
pub struct PasswordChangeRequired<U> {
    pub user: U,
    pub reason: Option<String>,
}

/// Risk was assessed and found worth acting on: the action does
/// something. `checkpoint` says whether it was at sign in or on a signed-in
/// request.
#[derive(Clone)]
#[non_exhaustive]
pub struct RiskAssessed<U> {
    pub user: U,
    pub risk: crate::risk::Risk,
    pub action: crate::risk::Action,
    pub checkpoint: crate::risk::Checkpoint,
}

/// Protected attributes were changed outside Keyring's flows, with
/// [`protection::without_protection`](crate::protection::without_protection):
/// the escape hatch around the email and password flows. It carries who
/// made the change, which the PHP package's listener reads from the guard.
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct ProtectionBypassed<U> {
    /// Whoever is signed in and made the change, if anyone is: not the user
    /// being changed.
    pub user: Option<U>,
    pub reason: Option<String>,
}

/// An email change, as the PHP package's `PendingChange` model is: without
/// its tokens, which never leave the server. It holds both addresses, so
/// keep it out of logs.
#[derive(Clone)]
#[non_exhaustive]
pub struct EmailChange {
    /// Its ID, a lowercase ULID, as the emailed links name it.
    pub id: String,
    /// The new address.
    pub value: String,
    /// The address it replaced.
    pub previous_value: Option<String>,
    /// When the new address confirmed, in seconds since the epoch.
    pub confirmed_at: Option<i64>,
    /// When the current address confirmed, when it had to.
    pub current_confirmed_at: Option<i64>,
    /// Whether the current address has to confirm too.
    pub needs_current_confirmation: bool,
    pub applied_at: Option<i64>,
    pub reverted_at: Option<i64>,
    pub cancelled_at: Option<i64>,
    pub expires_at: i64,
    /// Until when the old address can undo it, once it applied.
    pub revertable_until: Option<i64>,
    pub created_at: Option<i64>,
}

// By hand, so the addresses never reach a log through `{:?}`, as the PHP
// package hides them from serialisation.
impl std::fmt::Debug for EmailChange {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("EmailChange")
            .field("id", &self.id)
            .field("confirmed_at", &self.confirmed_at)
            .field("current_confirmed_at", &self.current_confirmed_at)
            .field("applied_at", &self.applied_at)
            .field("reverted_at", &self.reverted_at)
            .field("cancelled_at", &self.cancelled_at)
            .field("expires_at", &self.expires_at)
            .field("revertable_until", &self.revertable_until)
            .finish_non_exhaustive()
    }
}

/// A change of email address was asked for, and its emails sent.
#[derive(Clone)]
#[non_exhaustive]
pub struct EmailChangeRequested<U> {
    pub user: U,
    pub change: EmailChange,
}

/// An email change applied: both addresses that had to confirm did.
#[derive(Clone)]
#[non_exhaustive]
pub struct EmailChanged<U> {
    /// The user, with the new address.
    pub user: U,
    pub change: EmailChange,
}

/// The old address undid an email change ("this wasn't me").
#[derive(Clone)]
#[non_exhaustive]
pub struct EmailChangeReverted<U> {
    /// The user, with the address put back.
    pub user: U,
    pub change: EmailChange,
}

/// A signed-in user asked for something that isn't theirs, or that doesn't
/// exist: both get the same `404`.
#[derive(Clone)]
#[non_exhaustive]
pub struct AccessRefused<U> {
    pub user: U,
    /// What was asked for: `session`, `device`, `authenticator`, or
    /// `email_verification` for a verification link that's someone
    /// else's.
    pub resource: String,
    /// The ID the request sent, whatever it was: for a session, its handle.
    pub id: String,
}

/// A rate limiter on one of Keyring's routes refused a request, outside
/// the sign-in limits (which have [`Lockout`]): `keyring-login-options` on
/// passkey options, `keyring-session-changes` on signing out everywhere
/// else and changing the password, `keyring` on the form routes, and
/// `keyring-pages` on the email verification link's page.
#[derive(Clone)]
#[non_exhaustive]
pub struct RateLimited<U> {
    /// Whoever is signed in, if anyone is.
    pub user: Option<U>,
    pub limiter: String,
    /// The PHP package's name for the route that was asked for.
    pub route: Option<String>,
    /// Seconds until a request would be let through.
    pub retry_after: u64,
}

/// An emailed link was refused: a reset link's token (`password_reset`,
/// `token`), a verification link's signature (`verification.verify` or
/// `verification.verify.store`, `signature` or `expired`), or an email
/// change's link (`email_change_confirm` or `email_change_revert`: `token`
/// for a wrong one, `ended` for the right one to a change that's over, and
/// `unknown` for a change that doesn't exist), or an emailed code's sign-in
/// link (`sign_in_link`, `token` for one Keyring didn't make).
#[derive(Clone)]
#[non_exhaustive]
pub struct LinkRefused<U> {
    pub link: String,
    pub reason: String,
    pub user: Option<U>,
}

/// Why an impersonation ended, as the PHP package's
/// `ImpersonationEndReason`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImpersonationEndReason {
    Stopped,
    Expired,
    Revoked,
    ImpersonatorSessionEnded,
    Lost,
    SignedOut,
    Failed,
}

impl ImpersonationEndReason {
    /// Its value, as the PHP package stores it.
    pub fn key(self) -> &'static str {
        match self {
            Self::Stopped => "stopped",
            Self::Expired => "expired",
            Self::Revoked => "revoked",
            Self::ImpersonatorSessionEnded => "impersonator_session_ended",
            Self::Lost => "lost",
            Self::SignedOut => "signed_out",
            Self::Failed => "failed",
        }
    }
}

/// Someone signed in as another user, once its start is logged on both
/// accounts.
#[derive(Clone)]
#[non_exhaustive]
pub struct ImpersonationStarted<U> {
    pub impersonator: U,
    pub user: U,
    /// The impersonated session's handle.
    pub handle: String,
}

/// An impersonation ended, announced once by whichever request ended it.
/// `impersonator` is `None` once they're deleted, and `user` once they
/// can't be loaded; `handle` is `None` only when nothing says which session
/// it was. A start that failed (`Failed`, only ever in the security log)
/// fires none.
#[derive(Clone)]
#[non_exhaustive]
pub struct ImpersonationEnded<U> {
    pub impersonator: Option<U>,
    pub user: Option<U>,
    pub reason: ImpersonationEndReason,
    /// Whether the browser went back to the impersonator's own session.
    pub returned: bool,
    pub handle: Option<String>,
}

/// Dispatch an event, waiting for its listeners, as the PHP package's
/// `Event::dispatch()` does: a listener's error is returned.
pub(crate) async fn dispatch<E: Send + Sync + 'static>(event: E) -> laravel::Result<()> {
    laravel::event::dispatch(event).await
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(purpose: Purpose, factors: &[Proof]) -> FactorFailed<()> {
        FactorFailed {
            attempt: Some(Attempt::of(purpose, factors)),
            user: Some(()),
            authenticator: None,
            factor: "totp".into(),
            username: None,
        }
    }

    #[test]
    fn a_failure_after_the_password_says_so() {
        let event = failed(Purpose::Login, &[Proof::new(Factor::Password)]);

        assert!(event.after_first_factor());
        assert!(event.after_password());
        assert_eq!(event.first_factor().unwrap().factor, "password");
    }

    #[test]
    fn a_failure_after_a_passkey_or_in_a_confirm_has_no_first_factor() {
        let passkey = Proof {
            user_verified: true,
            ..Proof::new(Factor::Passkey)
        };

        assert!(!failed(Purpose::Login, &[passkey]).after_first_factor());
        assert!(!failed(Purpose::Confirm, &[Proof::new(Factor::Password)]).after_first_factor());
        assert!(
            FactorFailed::<()> {
                attempt: None,
                user: None,
                authenticator: None,
                factor: "password".into(),
                username: Some("a@b.test".into()),
            }
            .first_factor()
            .is_none()
        );
    }

    #[test]
    fn devices_without_a_name_are_unknown() {
        let device = Device {
            id: "01".into(),
            name: None,
            location: None,
        };

        assert_eq!(device.description(), "Unknown device");
    }

    #[test]
    fn devices_are_described_near_the_place_their_location_names() {
        let device = |location: serde_json::Value| Device {
            id: "01".into(),
            name: Some("Firefox on Windows".into()),
            location: Some(location),
        };

        assert_eq!(
            device(serde_json::json!({ "country": "GB", "city": "London" })).description(),
            "Firefox on Windows near London"
        );
        assert_eq!(
            device(serde_json::json!({ "country": "GB", "region": "Wales" })).description(),
            "Firefox on Windows near Wales"
        );
        // As PHP's `??`: an empty city is the place, so there's none.
        assert_eq!(
            device(serde_json::json!({ "country": "GB", "city": "" })).description(),
            "Firefox on Windows"
        );
        assert_eq!(
            device(serde_json::json!({ "latitude": 51.5 })).description(),
            "Firefox on Windows"
        );
    }
}
