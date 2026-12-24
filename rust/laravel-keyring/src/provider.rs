use std::marker::PhantomData;

use laravel::auth::{Authenticatable, MustVerifyEmail, UserProvider};
use laravel::config::{Config, Env};
use laravel::container::{Container, Registrar};
use laravel::foundation::ServiceProvider;
use laravel::notification::ReceivesMail;
use laravel::session::StartSession;

use crate::actions::{
    Actions, AuthorizesEnrollment, AuthorizesImpersonation, AuthorizesSignIn, ChangesEmails,
    CreatesNewUsers, Emails, RemembersLastLoginMethod, ResetsUserPasswords,
    SignsInAfterRegistering, UpdatesUserPasswords,
};
use crate::codes::{CodeFactor, CodeFactors};
use crate::config::KeyringConfig;
use crate::http::{
    AuthenticateSession, BearerCsrf, BearerSession, BearerTokens, BlockSession, EndUnsavedSignIns,
    RequirePasswordChange,
};
use crate::primary::{PrimaryFactor, PrimaryFactors};
use crate::second::{SecondFactor, SecondFactors};
use crate::user::IntegerId;

// Keyring's tables, which the crate's unit tests load as the provider adds them.
laravel::db::migrations!(pub(crate) fn migrations = "database/migrations");

/// Keyring's entry point: its config defaults, its migrations, its routes
/// and its middleware, for the users that `P` finds.
///
/// `P` is the user provider of the application's session guard, which the
/// application registers itself, with the provider as a service: a package
/// can't add a guard from a provider, since the `Registrar` has no handle on
/// the auth config. Keyring resolves `P` to find the user a typed username
/// names before checking the password, so the account's rate limits are its
/// user's. Its user implements Laravel for Rust's `ReceivesMail`, the address
/// Keyring's [security emails](crate::notifications) go to: `None` for a
/// user who gets none.
///
/// ```no_run,standalone_crate
/// # #[derive(Clone)] struct User;
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # impl laravel::notification::ReceivesMail for User {
/// #     fn mail_address(&self) -> Option<laravel::mail::Address> { None }
/// # }
/// # struct Users;
/// # impl laravel::auth::UserProvider for Users {
/// #     type User = User;
/// #     async fn find(&self, _: &i64) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn update_password(&self, _: &User, _: &laravel::hash::PasswordHash) -> laravel::Result<()> { Ok(()) }
/// #     async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> { Ok(()) }
/// # }
/// use laravel_keyring::KeyringServiceProvider;
///
/// laravel::Application::configure()
///     .with_providers(|providers| {
///         providers.add(KeyringServiceProvider::<Users>::new());
///     })
///     .with_services(|app| {
///         app.singleton(|_| async { Ok(Users) });
///     })
///     .with_auth(|auth, _| {
///         auth.session::<Users>();
///     });
/// ```
///
/// In the `web` group it puts [`BlockSession`] and [`EndUnsavedSignIns`]
/// just ahead of `StartSession`, and [`AuthenticateSession`] and
/// [`RequirePasswordChange`] at the end, unless `sessions.middleware` is
/// off ([`Sessions::middleware`](crate::config::Sessions::middleware)). An
/// application that replaces `StartSession` with middleware of its own type
/// gets neither of the first two. With `features.bearer_tokens` it also puts
/// [`BearerTokens`](crate::http::BearerTokens) first in the group,
/// [`BearerSession`](crate::http::BearerSession) ahead of [`BlockSession`]
/// and [`BearerCsrf`](crate::http::BearerCsrf) just after `StartSession`.
///
/// It registers Keyring's own listeners for its [events](crate::events):
/// the [security log](crate::security_log)'s and the
/// [security emails](crate::notifications)'.
///
/// The flows that run the application's own code take it here, as the PHP
/// package's `Keyring::createUsersUsing()` and the rest (see
/// [`actions`](crate::actions)), and are turned on in
/// [`KeyringConfig::features`](crate::config::Features). So do the code
/// factors of the application's own, such as text messages, with
/// [`code_factor`](Self::code_factor), their own first factors, such as a
/// partner's callback, with [`primary_factor`](Self::primary_factor), and
/// their own second factors, such as a hardware token, with
/// [`second_factor`](Self::second_factor).
pub struct KeyringServiceProvider<P: UserProvider> {
    actions: Actions<P::User>,
    codes: Vec<CodeFactor<P::User>>,
    primaries: Vec<PrimaryFactor<P::User>>,
    seconds: Vec<SecondFactor<P::User>>,
    policy: Option<std::sync::Arc<PolicyClosure<P::User>>>,
    passwords_when: Option<std::sync::Arc<PasswordsWhen<P::User>>>,
    steps: crate::pipeline::Steps,
    normalizer: Option<std::sync::Arc<Normalize>>,
    link_root: Option<std::sync::Arc<Root>>,
    timezone: Option<std::sync::Arc<crate::notifications::TimezoneOf<P::User>>>,
    provider: PhantomData<fn() -> P>,
}

type PolicyClosure<U> = dyn Fn(&U, &crate::policy::Attempt) -> crate::Requirement + Send + Sync;
/// Which users may have a password, as `allow_passwords_when()` takes it.
type PasswordsWhen<U> = dyn Fn(&U) -> bool + Send + Sync;

type Normalize = dyn Fn(&str) -> String + Send + Sync;
type Root = dyn Fn() -> String + Send + Sync;

impl<P: UserProvider> KeyringServiceProvider<P> {
    pub fn new() -> Self {
        Self {
            actions: Actions::default(),
            codes: Vec::new(),
            primaries: Vec::new(),
            seconds: Vec::new(),
            policy: None,
            passwords_when: None,
            steps: crate::pipeline::Steps::defaults(),
            normalizer: None,
            link_root: None,
            timezone: None,
            provider: PhantomData,
        }
    }

    /// A code factor of the application's own, such as a code by text
    /// message, as the PHP package's `CodeFactor` subclasses registered with
    /// `Keyring::factors()`: sign in, step-up and enrollment under its key
    /// work as they do for emailed codes, and its [`SendsCodes`](crate::codes::SendsCodes)
    /// sends the codes. Its key names it across the whole process.
    #[must_use]
    pub fn code_factor(mut self, factor: CodeFactor<P::User>) -> Self
    where
        P::User: Sync,
    {
        self.codes.push(factor);
        self
    }

    /// A first factor of the application's own, such as a partner's
    /// callback, as the PHP package's `PrimaryFactor` classes registered
    /// with `Keyring::factors()`: it signs in at `POST /login/{key}`, and
    /// with [`sign_in::attempt()`](crate::sign_in::attempt), through the
    /// same rate limits, pipeline, risk and policy as the password, and its
    /// [`IdentifiesUsers`](crate::primary::IdentifiesUsers) finds the user.
    /// See [`primary`](crate::primary). Its key names it across the whole
    /// process.
    #[must_use]
    pub fn primary_factor(mut self, factor: PrimaryFactor<P::User>) -> Self
    where
        P::User: Sync,
    {
        self.primaries.push(factor);
        self
    }

    /// A second factor of the application's own, such as a hardware token,
    /// as the PHP package's `Factor` classes registered with
    /// `Keyring::factors()`: offered and answered on the challenge and
    /// confirm pages under its key, counted as its categories say, and,
    /// once it's [`enrollable`](crate::second::SecondFactor::enrollable),
    /// added by users at `/user/authenticators/{key}`. Its
    /// [`ChecksProofs`](crate::second::ChecksProofs) checks the proof. See
    /// [`second`](crate::second). Its key names it across the whole process.
    #[must_use]
    pub fn second_factor(mut self, factor: SecondFactor<P::User>) -> Self
    where
        P::User: Sync,
    {
        self.seconds.push(factor);
        self
    }

    /// Registration's action, for `features.registration`.
    #[must_use]
    pub fn create_users_using(mut self, action: impl CreatesNewUsers<P::User>) -> Self {
        self.actions.set_create(action);
        self
    }

    /// Password resets' action, for `features.reset_passwords`.
    #[must_use]
    pub fn reset_user_passwords_using(mut self, action: impl ResetsUserPasswords<P::User>) -> Self {
        self.actions.set_reset(action);
        self
    }

    /// Password changes' action, for `features.update_passwords`.
    #[must_use]
    pub fn update_user_passwords_using(
        mut self,
        action: impl UpdatesUserPasswords<P::User>,
    ) -> Self {
        self.actions.set_update(action);
        self
    }

    /// Email changes' action, for `features.email_changes`: the PHP
    /// package's `Keyring::validateEmailChangesUsing()`, with the user's
    /// address and saving a new one, which the PHP package does on the
    /// model itself.
    #[must_use]
    pub fn change_emails_using(mut self, action: impl ChangesEmails<P::User>) -> Self {
        self.actions.set_email_changes(action);
        self
    }

    /// Who may sign in as whom, for `features.impersonation`, as the PHP
    /// package's `Keyring::allowImpersonationWhen()`: a closure given the
    /// impersonator and the user, or an [`AuthorizesImpersonation`]. Until
    /// it's given one, nobody may impersonate anyone.
    #[must_use]
    pub fn allow_impersonation_when(mut self, gate: impl AuthorizesImpersonation<P::User>) -> Self
    where
        P::User: Sync,
    {
        self.actions.set_impersonation(gate);
        self
    }

    /// Whether to remember how the browser signed in, for
    /// `features.last_login_method`, as the PHP package's
    /// `Keyring::rememberLastLoginMethodWhen()`: a closure given the request,
    /// the user and the method, or a [`RemembersLastLoginMethod`], such as
    /// one that asks the application's consent records. Until it's given
    /// one, every sign in is remembered.
    #[must_use]
    pub fn remember_last_login_method_when(
        mut self,
        when: impl RemembersLastLoginMethod<P::User>,
    ) -> Self
    where
        P::User: Sync,
    {
        self.actions.set_last_login_method(when);
        self
    }

    /// What signing in asks of each user and attempt, as the PHP package's
    /// `Keyring::require()` with a closure: given the user and the
    /// [`policy::Attempt`](crate::policy::Attempt), it returns the
    /// [`Requirement`](crate::Requirement). It takes the place of
    /// `KeyringConfig::policy`, which is one requirement for everybody. See
    /// [`policy`](crate::policy) for when it's asked.
    #[must_use]
    pub fn policy(
        mut self,
        policy: impl Fn(&P::User, &crate::policy::Attempt) -> crate::Requirement + Send + Sync + 'static,
    ) -> Self {
        self.policy = Some(std::sync::Arc::new(policy));
        self
    }

    /// Change the steps a verification runs through, as the PHP package's
    /// `Keyring::pipeline()`: add steps of the application's own, replace
    /// or remove the ones that aren't mandatory, or dangerously replace or
    /// remove the risk lock and the requirement. See
    /// [`pipeline`](crate::pipeline). A change Keyring refuses stops the
    /// application booting, with the reason.
    #[must_use]
    pub fn pipeline(
        mut self,
        change: impl FnOnce(crate::pipeline::Steps) -> crate::pipeline::Steps,
    ) -> Self {
        self.steps = change(self.steps);
        self
    }

    /// Show the time in each user's security emails in the timezone the
    /// closure gives for them, such as their own, as the PHP package's
    /// `SecurityNotice::timezoneUsing()`. It's asked as the notice is
    /// queued, in the request, since Laravel for Rust builds the email
    /// there. `None` or a blank name means UTC, the timezone the notices are
    /// made in, and so does a name that isn't a timezone, which is reported
    /// ([`UnknownTimezone`](crate::notifications::UnknownTimezone)), and the
    /// email still goes. The copies sent to an address the account no longer
    /// has aren't for a user, so they're in UTC, as the PHP package's
    /// `AnonymousNotifiable` has no timezone.
    #[must_use]
    pub fn timezone_using(
        mut self,
        timezone: impl Fn(&P::User) -> Option<String> + Send + Sync + 'static,
    ) -> Self {
        self.timezone = Some(std::sync::Arc::new(timezone));
        self
    }

    /// Who may add a sign-in method, as the PHP package's
    /// `Keyring::allowEnrollmentWhen()`: a closure given the user, or an
    /// [`AuthorizesEnrollment`]. It replaces Keyring's own rule, that a user
    /// type deriving `MustVerifyEmail` has verified its address, and that
    /// with `features.registration` on, addresses are verified at all
    /// (without it, enrolling is an error that says what to change). Only
    /// give one that checks the account is really its owner's.
    #[must_use]
    pub fn allow_enrollment_when(mut self, gate: impl AuthorizesEnrollment<P::User>) -> Self
    where
        P::User: Sync,
    {
        self.actions.set_enrollment(gate);
        self
    }

    /// Who may be signed in at all, as the PHP package's
    /// `Keyring::allowSignInWhen()`: a closure given the user, or an
    /// [`AuthorizesSignIn`]. Asked wherever a session starts or carries on;
    /// a user it turns away is answered like one that doesn't exist, and a
    /// session of theirs that makes a request is signed out with every
    /// other one (`not_allowed`).
    #[must_use]
    pub fn allow_sign_in_when(mut self, gate: impl AuthorizesSignIn<P::User>) -> Self
    where
        P::User: Sync,
    {
        self.actions.set_sign_in(gate);
        self
    }

    /// Which users may have a password, as the PHP package's
    /// `Keyring::allowPasswordsWhen()`: a closure given the user. For one it
    /// says no to, a password still in the users table counts nowhere, as
    /// though `factors.password` were off for them: signing in with it fails
    /// as a wrong one does, `PUT` and `DELETE /user/password` answer `404`, a
    /// reset sends nothing and its link is refused, and nothing holds them
    /// until they change it. Saying yes again brings back a hash left in
    /// place. [`allows_password()`](crate::allows_password) asks it from your
    /// own code.
    #[must_use]
    pub fn allow_passwords_when(
        mut self,
        allowed: impl Fn(&P::User) -> bool + Send + Sync + 'static,
    ) -> Self {
        self.passwords_when = Some(std::sync::Arc::new(allowed));
        self
    }

    /// Whether registering signs the new user in, as the PHP package's
    /// `Keyring::signInAfterRegistering()`: `false`, or a closure given the
    /// user and the request (a [`SignsInAfterRegistering`]), sends them to
    /// the login page with the `registered` status instead. Only asked with
    /// `registration.reveal_taken` on: where registration hides who has an
    /// account, nobody is signed in by registering.
    #[must_use]
    pub fn sign_in_after_registering(mut self, when: impl SignsInAfterRegistering<P::User>) -> Self
    where
        P::User: Sync,
    {
        self.actions.set_after_registering(when);
        self
    }

    /// Normalise usernames the application's own way, as the PHP package's
    /// `Keyring::normalizeUsernamesUsing()`: keep their case, say, or format
    /// phone numbers. Used wherever Keyring normalises a typed username or
    /// address: finding the user for a sign in (before the user provider's
    /// `find_for_login()`), rate limits, registration, password resets,
    /// verification, email changes and reserved addresses. Without it,
    /// usernames are trimmed and lowercased.
    #[must_use]
    pub fn normalize_usernames_using(
        mut self,
        normalize: impl Fn(&str) -> String + Send + Sync + 'static,
    ) -> Self {
        self.normalizer = Some(std::sync::Arc::new(normalize));
        self
    }

    /// Where emailed links start, in place of `APP_URL`, as the PHP
    /// package's `Keyring::linkRootUsing()`: for an application on several
    /// domains, the one this user is on. Don't take it from the request's
    /// `Host` header, which whoever sends the request controls.
    #[must_use]
    pub fn link_root_using(mut self, root: impl Fn() -> String + Send + Sync + 'static) -> Self {
        self.link_root = Some(std::sync::Arc::new(root));
        self
    }

    /// The users verify their email addresses, for
    /// `features.email_verification`: their type derives Laravel for Rust's
    /// `MustVerifyEmail`, and `P` implements `mark_email_as_verified`.
    #[must_use]
    pub fn verify_emails(mut self) -> Self
    where
        P::User: MustVerifyEmail,
    {
        self.actions.set_emails(Emails::of::<P>());
        self
    }
}

impl<P: UserProvider> Default for KeyringServiceProvider<P> {
    fn default() -> Self {
        Self::new()
    }
}

impl<P> ServiceProvider for KeyringServiceProvider<P>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    fn config(&self, config: &mut Config, env: &Env) {
        let mut keyring = KeyringConfig::from_env(env);
        keyring.code_factors = self
            .codes
            .iter()
            .map(|factor| factor.settings.clone())
            .collect();
        keyring.primary_factors = self
            .primaries
            .iter()
            .map(|factor| factor.settings.clone())
            .collect();
        keyring.second_factors = self
            .seconds
            .iter()
            .map(|factor| factor.settings.clone())
            .collect();
        config.set(keyring);
        // How the user's address is read where nothing can wait for the
        // container, such as a pending login's check that it hasn't changed.
        config.set(crate::actions::AddressOf::of(self.actions.clone()));
        // The policy closure, read wherever the policy is asked.
        if let Some(policy) = &self.policy {
            config.set(crate::policy::Policy(std::sync::Arc::clone(policy)));
        }
        // Which users may have a password, read wherever one counts.
        if let Some(allowed) = &self.passwords_when {
            config.set(crate::passwords::PasswordsWhen(std::sync::Arc::clone(
                allowed,
            )));
        }
        // The application's own way of normalising usernames, and of rooting
        // emailed links, read wherever Keyring does either.
        if let Some(normalizer) = &self.normalizer {
            config.set(crate::login::UsernameNormalizer(std::sync::Arc::clone(
                normalizer,
            )));
        }
        if let Some(root) = &self.link_root {
            config.set(crate::emails::LinkRoot(std::sync::Arc::clone(root)));
        }
        // The timezone each user's security emails show their time in.
        if let Some(timezone) = &self.timezone {
            config.set(crate::notifications::NoticeTimezone(std::sync::Arc::clone(
                timezone,
            )));
        }
        // The steps a verification runs through, as the application changed
        // them, and how their risk step carries out what it decides.
        config.set(crate::pipeline::Pipeline(self.steps.clone()));
        config.set(crate::risk::Enforcer::<P::User>::of::<P>());
        // How the app's own code takes a password away, which saves through
        // the provider.
        config.set(crate::passwords::ForceRemove::<P::User>::of::<P>());
        // How a function that takes only the user finds it again as stored.
        config.set(crate::user::Find::<P::User>::of::<P>());
    }

    // A setting that can't work stops the application at startup, as the PHP
    // package throws when the factor is constructed.
    async fn boot(&self, _app: &Container) -> laravel::Result<()> {
        let config = laravel::config().section::<KeyringConfig>().clone();

        // As the PHP package's `Steps` throws as `Keyring::pipeline()` runs
        // the change: a mistake shows at boot, not at the first sign in.
        if let Some(refused) = self.steps.refused().first() {
            return Err(laravel::Error::msg(format!("Keyring: {refused}")));
        }
        crate::pipeline::warn_dangerously_changed(&self.steps);

        crate::urls::check(&config)?;
        if let Some(totp) = &config.factors.totp {
            crate::login::check_window(totp.window)?;
        }
        if config
            .factors
            .recovery_codes
            .as_ref()
            .is_some_and(|recovery| recovery.count == 0)
        {
            return Err(laravel::Error::msg(
                "Keyring: KeyringConfig::factors.recovery_codes.count is 0. A set needs at least one code.",
            ));
        }
        crate::login::key_factors::check_settings(&config)?;
        crate::login::registration::check_settings(&config)?;
        crate::passwords::rules::check_settings(&config)?;
        crate::sessions::check_settings(&config)?;

        // A path is matched as a request's path, which always starts with a
        // slash: one written as a route name, or without its slash, never
        // matches, and an empty one leaves the whole list out.
        for entry in &config.sessions.continue_as_guest {
            if !entry.starts_with('/') {
                tracing::warn!(
                    target: "keyring",
                    "Keyring's sessions.continue_as_guest lists {entry:?}, which isn't a path starting with /. It never matches{}.",
                    if entry.is_empty() { ", and leaves the whole list out" } else { "" }
                );
            }
        }
        for entry in &config.impersonation.sign_out_routes {
            if !entry.starts_with('/') {
                tracing::warn!(
                    target: "keyring",
                    "Keyring's impersonation.sign_out_routes lists {entry:?}, which isn't a path starting with /. It never matches.",
                );
            }
        }
        crate::login::check_origins(&config)?;
        crate::codes::check_settings(&config, &self.codes)?;
        crate::primary::check_settings(&self.primaries)?;
        crate::second::check_settings(&self.seconds)?;

        // Said once a day, as the schedule is read every minute. Said every
        // time when the cache can't say whether it was today.
        if let Some(problem) = crate::console::sweep_problem(&config) {
            match laravel::cache::add(
                "keyring:sweep:problem",
                true,
                std::time::Duration::from_secs(86_400),
            )
            .await
            {
                Ok(true) => tracing::warn!("{problem}"),
                Ok(false) => {}
                Err(error) => tracing::warn!(
                    "{problem} (The cache couldn't keep this to once a day: {error})"
                ),
            }
        }

        // As the PHP package's `checkImpersonationLifetime()`: one that
        // lasts no time at all would end every impersonation as it began.
        if config.features.impersonation && config.impersonation.lifetime.is_zero() {
            return Err(laravel::Error::msg(
                "Keyring: impersonation.lifetime is zero. Set it to a duration longer than nothing, such as an hour.",
            ));
        }

        // A cookie kept for less than a minute would be gone before the
        // next sign in, as the PHP package checks it at boot.
        if config.features.last_login_method
            && config.last_login_method.cookie_lifetime < std::time::Duration::from_secs(60)
        {
            return Err(laravel::Error::msg(format!(
                "Keyring: last_login_method.cookie_lifetime is {:?}. Set it to a duration of a minute or more, such as 30 days.",
                config.last_login_method.cookie_lifetime
            )));
        }
        crate::last_login_method::check_settings(&config, &laravel::config())?;

        self.actions.check(&config)
    }

    fn register(&self, app: &mut Registrar) {
        app.migrations().add(migrations());
        app.instance(self.actions.clone());
        app.instance(crate::impersonation::Accounts::<P::User>::of::<P>());
        app.instance(crate::sign_in::SignIns::<P::User>::of::<P>());
        app.instance(crate::passwords::unsettled::Settler::<P::User>::of::<P>());
        app.instance(crate::deletion::Deletions::<P::User>::of::<P>());
        // `sign_in::as_user()` refusing a browser that's impersonating
        // someone, answered as Keyring's routes answer it: the
        // `impersonating` status for JSON, and a plain `403` page otherwise.
        app.errors().render(
            |_: &crate::sign_in::Impersonating, request: &laravel::http::Request, _| {
                crate::http::refuse_while_impersonating(request).ok()
            },
        );
        // Why Keyring refused, in the JSON of its refusals.
        crate::http::render_reasons(app.errors());
        // Known by their keys from here on, wherever a factor is read. One
        // that's refused stops the application booting, with the reason.
        for factor in &self.codes {
            let _ = crate::codes::register(&factor.settings);
        }
        app.instance(CodeFactors(std::sync::Arc::new(self.codes.clone())));
        for factor in &self.primaries {
            let _ = crate::primary::register(&factor.settings);
        }
        app.instance(PrimaryFactors(std::sync::Arc::new(self.primaries.clone())));
        for factor in &self.seconds {
            let _ = crate::second::register(&factor.settings);
        }
        app.instance(SecondFactors(std::sync::Arc::new(self.seconds.clone())));
        // The routes of the features that are on, as the config has them
        // once the application's `with_config` has run, unless the
        // application places them itself with `http::routes()`.
        let config = app.config().section::<KeyringConfig>().clone();
        // Its further WebAuthn factors, known by their keys as the others.
        crate::login::key_factors::register(&config);
        if config.routes {
            let routed = config.clone();
            app.routing()
                .web(move |route| crate::http::routes::<P>(route, &routed));
        }
        app.middleware().web(|web| {
            // Replacing StartSession with the three keeps its place, so the
            // lock is taken after the cookies are decrypted and before the
            // session is read.
            //
            // With bearer tokens, the token is read ahead of the cookies
            // being decrypted, its session put in the session cookie's
            // place once they are, and the request let through the CSRF
            // check once the session has started. An application that
            // replaced StartSession gets none of them.
            if config.features.bearer_tokens && web.contains::<StartSession>() {
                web.prepend(BearerTokens);
                web.replace((
                    BearerSession,
                    BlockSession,
                    EndUnsavedSignIns,
                    StartSession,
                    BearerCsrf,
                ));
            } else {
                web.replace((BlockSession, EndUnsavedSignIns, StartSession));
            }
            // Unless the application adds them itself, with
            // `sessions.middleware` off.
            if config.sessions.middleware {
                web.append(AuthenticateSession::<P>::new());
                web.append(RequirePasswordChange::<P>::new());
            }
        });
        // Ahead of the application's own, as the PHP package subscribes
        // its listeners when it boots.
        crate::auth_events::listen::<P>(app.events());
        crate::security_log::listen::<P::User>(app.events());
        crate::notifications::listen::<P::User>(app.events());
        // After Keyring's own listeners, so an application's listener on
        // Laravel for Rust's auth events that fails can't keep the security
        // log's entry or a notice from being written.
        crate::auth_events::forward::<P::User>(app.events());
        app.commands()
            .add::<crate::console::Prune>()
            .add::<crate::console::Sweep>()
            .add::<crate::console::SignOut<P>>()
            .add::<crate::console::Import>()
            .add::<crate::console::Install>();
        // As the PHP package's `schedulePruning()`: the sweep first, which
        // leaves less for the prune. Held by one runner at a time, with a
        // lock that a server that died lets go of within a few runs.
        if let Some(every) = crate::console::sweep_every(&config) {
            app.schedule()
                .command("keyring:sweep")
                .cron(crate::console::cron(every))
                .without_overlapping_for(crate::console::lock_for(every))
                .on_one_runner();
        }
        if let Some(at) = &config.prune_at {
            app.schedule().command("keyring:prune").daily_at(at);
        }
    }
}
