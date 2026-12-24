//! Keyring's settings, with the defaults of the PHP package's config/keyring.php
//! for the parts this crate has ported so far.

use std::time::Duration;

use laravel::config::Env;

/// Keyring's config section. [`KeyringServiceProvider`](crate::KeyringServiceProvider)
/// sets the defaults, and an application changes them in `with_config`:
///
/// ```no_run
/// # fn configure() -> laravel::foundation::ApplicationBuilder {
/// laravel::Application::configure().with_config(|config, _| {
///     config.section_mut::<laravel_keyring::KeyringConfig>().home = "/home".into();
/// })
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct KeyringConfig {
    /// Where a sign in sends the user: the `redirect` of the JSON answer.
    pub home: String,
    /// Whether the provider registers Keyring's routes, in the `web` group,
    /// as the PHP package's `routes`. Set it to `false` to place them
    /// yourself with [`http::routes()`](crate::http::routes), the PHP
    /// package's `Keyring::routes()`.
    pub routes: bool,
    /// The path Keyring's routes are under, as the PHP package's `prefix`,
    /// such as `/account` for `/account/login`: empty, as it starts, for
    /// none. Every URL Keyring makes for one of its own pages follows it:
    /// redirects, the URLs in its JSON answers and the links it emails.
    pub prefix: String,
    /// The host Keyring's routes answer on, as the PHP package's `domain`,
    /// such as `auth.example.com`: `None`, as it starts, for every host the
    /// application answers on. Redirects and the URLs in Keyring's JSON
    /// answers to its own pages go to this host, with the request's scheme
    /// and port; emailed links still start from `APP_URL` (with the
    /// prefix), as the PHP package's do. A page on this host counts as one
    /// of the application's own, to come back to after signing in or
    /// confirming, beside the request's and `APP_URL`'s. It must be a plain
    /// host, without `{parameters}` or a port (a scheme is dropped):
    /// anything else stops the application starting.
    pub domain: Option<String>,
    /// The input field the login form sends the username in, and the field
    /// a refused sign in puts its error on.
    pub username: String,
    /// The guard name recorded with each session, as the PHP package keeps it.
    pub guard: String,
    /// What `keyring_authenticators` and `keyring_failure_counts` record as
    /// the user's type, in `authenticatable_type`. The PHP package writes the
    /// user model's morph class there (`$user->getMorphClass()`): its class
    /// name, such as `App\Models\User`, or its alias in the morph map. Set it
    /// to what the PHP side writes when the two share a database.
    ///
    /// A user ID with authenticators under any other type refuses to sign
    /// in, with an error that names both, rather than signing in on the
    /// password alone: one user type per application, for now.
    pub authenticatable_type: String,
    /// What `keyring_sessions` records as the user's type, in `user_type`.
    /// The PHP package writes the connection and table the user's ID is
    /// unique in, as `connection:table` (`RegisteredSession::typeOf()`),
    /// such as `pgsql:users`. `KEYRING_SESSION_USER_TYPE` sets it without
    /// code; the default is the `DB_CONNECTION` and the `users` table. Set
    /// it to what the PHP side writes when the two share a database. Anything
    /// that isn't `connection:table`, both parts there, stops the
    /// application booting.
    ///
    /// A user ID with open sessions that haven't expired under another
    /// `connection:table` for the same table refuses to sign in, however long
    /// they've gone unused, with an error that names both, rather than
    /// splitting the user's sessions between the two types. Ending the
    /// user's sessions everywhere, or on a device, ends those too.
    pub session_user_type: String,
    /// Every refused sign in takes at least this long, so response timing
    /// doesn't reveal whether an account exists. Keep it comfortably longer
    /// than one password hash takes.
    pub timebox: Duration,
    pub limits: Limits,
    pub sessions: Sessions,
    /// How long a sign in that proved its password waits for its second
    /// factor before it has to start again: the PHP package's
    /// `pending_logins.keep_for`.
    pub pending_logins: Duration,
    /// Which of Keyring's own factors the application has, and how each is
    /// set up, as the PHP package's `Keyring::factors([...])` lists them:
    /// the password, authenticator apps, recovery codes and passkeys unless
    /// it's changed. Emailed codes, security keys and single sign-on are
    /// turned on in their own sections (`email_codes`,
    /// `webauthn.security_keys` and `sso`), and the application's own
    /// factors by giving them to the provider.
    pub factors: Factors,
    /// Emailed codes, the PHP package's `EmailCode::asExtraStep()` or
    /// `EmailCode::asSignIn()`: off (`None`) until the application turns
    /// them on, as the PHP package's is only registered when asked for.
    /// Whoever controls the inbox can reset the password too, so an emailed
    /// code is never a factor: as a step at sign in it counts toward no
    /// assurance level, and as a sign in of its own
    /// ([`EmailCodes::as_sign_in`]) it's AAL1 alone and adds nothing beside
    /// a factor.
    pub email_codes: Option<EmailCodes>,
    /// The application's own code factors, as the provider was given them
    /// with [`code_factor`](crate::KeyringServiceProvider::code_factor):
    /// the provider writes them, so this application's factors are its own
    /// even where another in the process has others.
    pub(crate) code_factors: Vec<crate::codes::Settings>,
    /// The application's own first factors, as the provider was given them
    /// with [`primary_factor`](crate::KeyringServiceProvider::primary_factor),
    /// written by the provider as the code factors are.
    pub(crate) primary_factors: Vec<crate::primary::Settings>,
    /// The application's own second factors, as the provider was given them
    /// with [`second_factor`](crate::KeyringServiceProvider::second_factor),
    /// written by the provider as the code factors are.
    pub(crate) second_factors: Vec<crate::primary::Settings>,
    pub webauthn: WebAuthn,
    pub devices: Devices,
    /// How recently the user must have proved who they are to change how
    /// they're signed in on Keyring's own routes, such as signing out their
    /// other sessions: the PHP package's `changes_middleware`,
    /// `keyring.fresh:15m`. Older than this, those routes answer `423`
    /// naming the confirm page. `None` lets them through on any signed-in
    /// session, as an empty `changes_middleware` does. It doesn't reach an
    /// application's own routes: [`RequireFreshVerification`](crate::http::RequireFreshVerification)
    /// there goes by the window it was given.
    pub changes_fresh_for: Option<Duration>,
    pub security_log: SecurityLog,
    /// Which security emails Keyring sends, as the PHP package's
    /// `Keyring::notifications()` turns them on and off.
    pub notifications: Notifications,
    /// Where to reach the application's support, a URL or an address, which
    /// every security email ends with as who to contact, as NIST SP
    /// 800-63B-4 (Sec. 4.6) asks. `None` leaves the line out.
    pub support_contact: Option<String>,
    /// The application's page for sign-in methods, which the emails about a
    /// sign-in method added or recovery codes made link to: a path, such as
    /// `/settings/security`, or a full URL. `None` for no link.
    pub authenticators_url: Option<String>,
    /// What Keyring keeps of a request's IP address, in the security log,
    /// the security emails, the sessions list and the devices, as the PHP
    /// package's `Keyring::recordIpsUsing()`: the network rather than the
    /// machine, say, or `None` to keep none. `None` here keeps the address
    /// as [`client_ip`](crate::client_ip) gives it. The rate limits always
    /// go by the real address.
    pub record_ips_using: Option<fn(&laravel::http::Request) -> Option<String>>,
    /// The visitor's IP address, for an application that works it out
    /// itself, such as from a header its host sets that the framework's
    /// `trust_proxies` can't read. Keyring goes by it everywhere it reads an
    /// address: the rate limits keyed by address, the sessions list, the
    /// devices, the security log and the security emails, and what
    /// `record_ips_using` is given to shorten through
    /// [`client_ip`](crate::client_ip). `None` here takes `Request::ip()`.
    pub client_ip_using: Option<fn(&laravel::http::Request) -> std::net::IpAddr>,
    /// What signing in asks of a user, the PHP package's `Keyring::require()`
    /// given a requirement: AAL2 as far as their authenticators can give it
    /// (`Requirement::aal2().if_enrolled()`) unless it's changed. A
    /// fresh verification asks at least as much. To decide for each user
    /// and attempt, give the provider a closure instead
    /// ([`KeyringServiceProvider::policy`](crate::KeyringServiceProvider::policy)),
    /// which takes its place.
    pub policy: crate::Requirement,
    pub authenticator_changes: AuthenticatorChanges,
    /// How long an enrollment begun at `POST /user/authenticators/{factor}`
    /// can be confirmed for: the PHP package's `enrollments.keep_for`.
    pub enrollments: Duration,
    /// The flows the application turns on, as the PHP package's `features`.
    pub features: Features,
    /// The input field registration and password resets read the address
    /// from, as the PHP package's `email`.
    pub email: String,
    /// How registration answers, as the PHP package's `registration` section.
    pub registration: Registration,
    /// Password reset links, as Laravel's password broker keeps them.
    pub passwords: Passwords,
    /// How long an email verification link works, as Laravel's
    /// `auth.verification.expire`.
    pub verification_expire: Duration,
    /// Where a user held until they choose a new password changes it, as the
    /// PHP package's `password_change_url`: a path or a full URL. It's the
    /// `redirect` of the `403` `change-password` answer.
    pub password_change_url: Option<String>,
    /// Paths of the application's own a held user may still reach, as the
    /// PHP package's `password_change_except` (which names routes). A
    /// trailing `*` matches any path that starts with what comes before it.
    pub password_change_except: Vec<String>,
    /// Where a user who has to set up another sign-in method before a
    /// confirm can help is sent, as the PHP package's `enrollment_url`: a
    /// path or a full URL. It's the `redirect` of the `403` `enroll-first`
    /// answer, and a browser that doesn't ask for JSON is sent there with
    /// the status. `None` answers that browser with a `403`.
    /// [`RequireEnrollment`](crate::http::RequireEnrollment) always lets
    /// the page through.
    pub enrollment_url: Option<String>,
    /// Paths of the application's own a user who still has to enroll may
    /// reach meanwhile, past
    /// [`RequireEnrollment`](crate::http::RequireEnrollment), as the PHP
    /// package's `enrollment_except` (which names routes): anything the
    /// enrollment page calls. A `*` matches anything, as in `/api/settings/*`.
    pub enrollment_except: Vec<String>,
    /// How Keyring's pages render for a browser that doesn't ask for JSON,
    /// as the PHP package's `pages` setting and `Keyring::page()`.
    pub pages: Pages,
    /// The application's own answers in place of Keyring's, as the PHP
    /// package's `Keyring::respondWith()`.
    pub responses: Responses,
    /// Risk signals and what to do about them, as the PHP package's `risk`
    /// section and `Keyring::risk()`.
    pub risk: RiskSettings,
    /// Changing the email address, as the PHP package's `email_changes`
    /// section has it.
    pub email_changes: EmailChanges,
    /// Attributes of the user's besides the password and the address that
    /// only Keyring's flows may change, as the PHP package's `protected`.
    /// See [`protection`](crate::protection).
    pub protected: Vec<String>,
    /// Single sign-on's identity providers, the PHP package's `sso`
    /// section, for `features.sso`.
    pub sso: crate::sso::SsoConfig,
    /// Signing in as another user, the PHP package's `impersonation`
    /// section, for `features.impersonation`.
    pub impersonation: Impersonation,
    /// The cookie that remembers how each browser last signed in, the PHP
    /// package's `last_login_method` section, for
    /// `features.last_login_method`.
    pub last_login_method: LastLoginMethod,
    /// When `keyring:prune` runs each day, `HH:MM` in UTC (Laravel for Rust's
    /// scheduler reads every time in UTC, where the PHP package's uses
    /// the app's timezone), as the PHP package's `prune_at`. A time that
    /// isn't `HH:MM` stops the application starting. The provider adds it to
    /// Laravel for Rust's scheduler, so it runs wherever `schedule:run` does.
    /// `None` leaves scheduling it to the application.
    pub prune_at: Option<String>,
}

/// How Keyring renders its pages (`login`, `challenge`, `confirm`,
/// `register`, `forgot-password`, `reset-password`, `verify-email`,
/// `email-verification`, `email-change`, `sign-in-link` and
/// `device-report`), as the PHP package's `pages` setting and
/// `Keyring::page()`.
///
/// A JSON request gets the page's name and props, `{ "page", "props" }`,
/// for a frontend to render. Any other request gets the page as an Inertia
/// component, `auth/{name}` by default, when the request ran Laravel for Rust's
/// Inertia middleware (with the crate's `inertia` feature), or else as the
/// view of that name (`auth.login`), given the props as its data. A view
/// that doesn't exist is a [`MissingPage`](crate::http::MissingPage)
/// error.
///
/// ```no_run
/// # fn configure() -> laravel::foundation::ApplicationBuilder {
/// laravel::Application::configure().with_config(|config, _| {
///     let pages = &mut config.section_mut::<laravel_keyring::KeyringConfig>().pages;
///
///     // Another component for the login page.
///     pages.page("login", "Auth/SignIn");
///     // An answer of the application's own for the challenge page, for
///     // JSON requests too.
///     pages.render_using("challenge", |_request, props| {
///         Ok(laravel::http::IntoResponse::into_response(laravel::http::Json(props)))
///     });
/// })
/// # }
/// ```
#[derive(Clone)]
pub struct Pages {
    /// Whether Keyring renders its pages, the PHP package's `pages`. Turn it
    /// off when every page is in a frontend Laravel for Rust doesn't serve:
    /// anything but a JSON request for a page is then a `404`, unless the
    /// application renders that page itself with
    /// [`render_using`](Self::render_using).
    pub enabled: bool,
    overrides: std::collections::BTreeMap<String, Page>,
}

/// What the application gave for one of Keyring's pages.
#[derive(Clone)]
pub(crate) enum Page {
    /// Another Inertia component, or view, to render it as.
    Component(String),
    /// An answer of the application's own.
    Render(RenderPage),
}

/// An answer of the application's own for one of Keyring's pages, given the
/// request and the page's props.
pub type RenderPage = std::sync::Arc<
    dyn Fn(&laravel::http::Request, serde_json::Value) -> laravel::Result<laravel::http::Response>
        + Send
        + Sync,
>;

impl Pages {
    /// Render a page as another Inertia component, or another view (the
    /// component's slashes become dots), as the PHP package's
    /// `Keyring::page('login', 'Auth/SignIn')`.
    pub fn page(&mut self, name: &str, component: impl Into<String>) -> &mut Self {
        self.overrides
            .insert(name.to_owned(), Page::Component(component.into()));
        self
    }

    /// Answer a page with the application's own response, given the props
    /// Keyring would render it with, as the PHP package's `Keyring::page()`
    /// with a closure. It answers JSON requests too, and pages that are off.
    pub fn render_using(
        &mut self,
        name: &str,
        render: impl Fn(
            &laravel::http::Request,
            serde_json::Value,
        ) -> laravel::Result<laravel::http::Response>
        + Send
        + Sync
        + 'static,
    ) -> &mut Self {
        self.overrides
            .insert(name.to_owned(), Page::Render(std::sync::Arc::new(render)));
        self
    }

    /// What the application gave for a page, if anything.
    pub(crate) fn get(&self, name: &str) -> Option<&Page> {
        self.overrides.get(name)
    }
}

impl Default for Pages {
    fn default() -> Self {
        Self {
            enabled: true,
            overrides: std::collections::BTreeMap::new(),
        }
    }
}

impl std::fmt::Debug for Pages {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Pages")
            .field("enabled", &self.enabled)
            .field("overrides", &self.overrides.keys().collect::<Vec<_>>())
            .finish()
    }
}

/// The application's own answers in place of Keyring's, as the PHP
/// package's `Keyring::respondWith()` binds its own response contracts.
/// Each function is asked about every [`KeyringResponse`](crate::http::KeyringResponse),
/// the last added first, and gives a response for the ones it replaces and
/// `None` for the rest, which Keyring answers its own way
/// ([`KeyringResponse::to_response`](crate::http::KeyringResponse::to_response)).
///
/// ```no_run
/// use laravel::http::{IntoResponse, Redirect};
/// use laravel_keyring::http::KeyringResponse;
///
/// # fn configure() -> laravel::foundation::ApplicationBuilder {
/// laravel::Application::configure().with_config(|config, _| {
///     config
///         .section_mut::<laravel_keyring::KeyringConfig>()
///         .responses
///         .respond_with(|request, response| match response {
///             // Signed out: to the application's own page.
///             KeyringResponse::Logout if !laravel_keyring::http::wants_json(request) => {
///                 Some(Redirect::to("/goodbye").into_response())
///             }
///             _ => None,
///         });
/// })
/// # }
/// ```
#[derive(Clone, Default)]
pub struct Responses {
    respond: Vec<RespondWith>,
}

/// One of the application's answers, for [`Responses::respond_with`].
pub type RespondWith = std::sync::Arc<
    dyn Fn(
            &laravel::http::Request,
            &crate::http::KeyringResponse,
        ) -> Option<laravel::http::Response>
        + Send
        + Sync,
>;

impl Responses {
    /// Answer some of Keyring's responses the application's own way.
    pub fn respond_with(
        &mut self,
        respond: impl Fn(
            &laravel::http::Request,
            &crate::http::KeyringResponse,
        ) -> Option<laravel::http::Response>
        + Send
        + Sync
        + 'static,
    ) -> &mut Self {
        self.respond.push(std::sync::Arc::new(respond));
        self
    }

    /// The application's answer, from the last function added that gives
    /// one.
    pub(crate) fn answer(
        &self,
        request: &laravel::http::Request,
        response: &crate::http::KeyringResponse,
    ) -> Option<laravel::http::Response> {
        self.respond
            .iter()
            .rev()
            .find_map(|respond| respond(request, response))
    }
}

impl std::fmt::Debug for Responses {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Responses")
            .field("respond", &self.respond.len())
            .finish()
    }
}

/// The flows the application turns on, as the PHP package's `Features`.
/// Signing in and out, challenges, step-up and the sessions list are always
/// there. Each of the first four needs an action from the application, given
/// to [`KeyringServiceProvider`](crate::KeyringServiceProvider): a feature
/// that's on without one stops the application booting. Those four start off
/// here, where the PHP package's config turns them on, since an application
/// has to write its actions first. Managing authenticators and devices
/// start off, as in the PHP package's config.
#[derive(Debug, Clone, Default)]
pub struct Features {
    /// `GET` and `POST /register`, through the application's
    /// [`CreatesNewUsers`](crate::CreatesNewUsers): `Features::registration()`.
    /// Unless `registration.reveal_taken` is on, it needs
    /// `email_verification` too.
    pub registration: bool,
    /// `/forgot-password` and `/reset-password`, through the application's
    /// [`ResetsUserPasswords`](crate::ResetsUserPasswords):
    /// `Features::resetPasswords()`.
    pub reset_passwords: bool,
    /// `/email/verify` and its emailed link: `Features::emailVerification()`.
    /// The user type derives Laravel for Rust's `MustVerifyEmail`, and the
    /// provider is told with
    /// [`verify_emails`](crate::KeyringServiceProvider::verify_emails).
    pub email_verification: bool,
    /// `PUT /user/password`, through the application's
    /// [`UpdatesUserPasswords`](crate::UpdatesUserPasswords):
    /// `Features::updatePasswords()`.
    pub update_passwords: bool,
    /// `/user/authenticators`: adding, renaming and removing authenticators,
    /// `Features::manageAuthenticators()`. Off, as the PHP package's config
    /// starts it, until the application has a page for them: without it,
    /// users can't set up a sign-in method beyond their password.
    pub manage_authenticators: bool,
    /// `/user/email` and its emailed links: changing the email address,
    /// confirmed from both addresses and undone from the old one,
    /// `Features::emailChanges()`. It needs the application's
    /// [`ChangesEmails`](crate::ChangesEmails), and protects the address
    /// (see [`protection`](crate::protection)).
    pub email_changes: bool,
    /// Devices, `Features::devices()`: the device cookie, `/user/devices`,
    /// trusted devices and the "this wasn't me" link. Off, as the PHP
    /// package's config starts it: without it no device is recorded or
    /// found.
    pub devices: bool,
    /// Signing in with an identity provider from `sso.providers`, linking
    /// an account there and confirming a step-up through it: the PHP
    /// package's `SingleSignOn` factor. Its routes are only registered
    /// while `sso.providers` lists a provider too, and linking, `POST
    /// /user/authenticators/sso`, needs `manage_authenticators`.
    pub sso: bool,
    /// Signing in as another user and coming back, `POST /impersonate/{user}`
    /// and `POST` or `DELETE /impersonate`: `Features::impersonation()`.
    /// Nobody may impersonate anyone until the application says who may,
    /// with [`allow_impersonation_when`](crate::KeyringServiceProvider::allow_impersonation_when).
    /// Off, as the PHP package's config starts it.
    pub impersonation: bool,
    /// Bearer session tokens, `Features::bearerTokens()`: a client that
    /// sends `Authorization: Bearer <token>` with a token of the app's, or
    /// `Keyring-Session: bearer` to be given one, has its session from the
    /// token rather than the cookie, and its new tokens in
    /// `Keyring-Session-Token` (see
    /// [`BearerTokens`](crate::http::BearerTokens)). It needs a session
    /// driver that keeps sessions on the server. Off, as the PHP package's
    /// config starts it: then those headers are ignored.
    pub bearer_tokens: bool,
    /// Remembering in a cookie how each browser last signed in, for a
    /// "Last used" hint on the login page, which gets it as the
    /// `lastLoginMethod` prop: `Features::lastLoginMethod()`. See
    /// [`last_login_method`](crate::last_login_method). The application can
    /// ask for consent first with
    /// [`remember_last_login_method_when`](crate::KeyringServiceProvider::remember_last_login_method_when).
    /// Off, as the PHP package's config starts it.
    pub last_login_method: bool,
}

/// The cookie that remembers how each browser last signed in, as the PHP
/// package's `last_login_method` section has it.
#[derive(Debug, Clone)]
pub struct LastLoginMethod {
    /// The cookie's name. `None` names it `last_login_method` over plain
    /// HTTP, and prefixes it over HTTPS as the device cookie is:
    /// `__Host-last_login_method`, or `__Secure-last_login_method` when the
    /// session cookie is shared with subdomains or kept to a path. The
    /// cookie is never encrypted, so leave it out of `EncryptCookies` (see
    /// [`unencrypted_cookies`](crate::last_login_method::unencrypted_cookies)).
    pub cookie: Option<String>,
    /// How long the browser keeps it after each sign in: 30 days. Anything
    /// under a minute stops the application booting while the feature is on.
    pub cookie_lifetime: Duration,
    /// Whether the cookie is kept from the page's scripts, leaving only the
    /// login page's prop with it: off, so they can read it.
    pub http_only: bool,
}

impl Default for LastLoginMethod {
    fn default() -> Self {
        Self {
            cookie: None,
            cookie_lifetime: Duration::from_secs(30 * 24 * 60 * 60),
            http_only: false,
        }
    }
}

/// Signing in as another user, as the PHP package's `impersonation`
/// section has it.
#[derive(Debug, Clone)]
pub struct Impersonation {
    /// How long an impersonation lasts before it ends by itself and the
    /// browser goes back: an hour. `sessions.absolute` caps it.
    pub lifetime: Duration,
    /// Whether the user's sessions list shows the impersonated session, with
    /// who is in it. Hidden, it still ends with the user's other sessions.
    pub show_in_sessions: bool,
    /// Whether [`activity`](crate::security_log::activity) shows the
    /// `impersonation_started` and `impersonation_ended` entries. They're
    /// written either way.
    pub show_in_activity: bool,
    /// What starting asks of the impersonator's session, the PHP package's
    /// `middleware`, by default `['keyring:aal2', 'keyring.fresh:15m']`:
    /// AAL2 reached, and the strongest the account can give proved within
    /// `fresh_for`. `false` and `None` ask for nothing more, as an empty
    /// list does.
    pub requires_aal2: bool,
    pub fresh_for: Option<Duration>,
    /// Where starting goes, `home` when `None`.
    pub redirect_url: Option<String>,
    /// Where stopping, or running out, goes back to, `home` when `None`.
    pub return_url: Option<String>,
    /// Paths of the application's own routes that sign out, a trailing `*`
    /// matching the rest, where the PHP package's `sign_out_routes` names
    /// routes. They match a request one of the application's routes
    /// answers, on any method but `GET`, `HEAD` and `OPTIONS`.
    /// Keyring's `POST /logout`, and such a request to one of these, sign
    /// the browser out even when the impersonation is over by the time they
    /// arrive: they never go back, so a broad path signs out every such
    /// request under it.
    pub sign_out_routes: Vec<String>,
}

impl Default for Impersonation {
    fn default() -> Self {
        Self {
            lifetime: Duration::from_secs(60 * 60),
            show_in_sessions: true,
            show_in_activity: true,
            requires_aal2: true,
            fresh_for: Some(Duration::from_secs(15 * 60)),
            redirect_url: None,
            return_url: None,
            sign_out_routes: Vec::new(),
        }
    }
}

/// How registration answers, as the PHP package's `registration` section.
#[derive(Debug, Clone)]
pub struct Registration {
    /// Say when an address is taken, and sign new users in straight away,
    /// rather than answer the same for every address: `reveal_taken`.
    pub reveal_taken: bool,
    /// Keep a user whose address isn't verified from signing in, but from
    /// the browser that followed their verification link, where signing in
    /// verifies it. The PHP package does this while its registration hides
    /// who has an account, which its default config does, so this is on by
    /// default: keep it as the PHP side has it when the two share users,
    /// whether or not registration is on here. It only reaches a user type
    /// that verifies its address ([`verify_emails`](crate::KeyringServiceProvider::verify_emails)).
    pub verified_before_sign_in: bool,
}

impl Default for Registration {
    fn default() -> Self {
        Self {
            reveal_taken: false,
            verified_before_sign_in: true,
        }
    }
}

/// Password reset links, as Laravel's password broker keeps them, in the
/// `password_reset_tokens` table a new Laravel app has, so a link either
/// side sends works on the other. The application's migrations create the
/// table, as a Laravel app's do.
#[derive(Debug, Clone)]
pub struct Passwords {
    /// How long a link works, as `auth.passwords.users.expire`: an hour.
    pub expire: Duration,
    /// How soon after a link is sent another can be, as
    /// `auth.passwords.users.throttle`: a minute.
    pub throttle: Duration,
    /// The fewest characters a new password needs beside a second factor,
    /// as the PHP package's `passwords.min_with_mfa`: eight.
    /// [`PasswordRules`](crate::PasswordRules) asks for it once the user
    /// has one. Under eight stops the application booting.
    pub min_with_mfa: usize,
    /// The fewest characters a password needs on its own, as
    /// `passwords.min_without_mfa`: 15. [`PasswordRules`](crate::PasswordRules)
    /// asks for it at registration and while the user has no second factor,
    /// and removing the last second factor refuses a password shorter than
    /// this. Under eight stops the application booting.
    pub min_without_mfa: usize,
    /// The most characters a new password may have, as `passwords.max`:
    /// 128. Under bcrypt, 72 bytes come first.
    pub max: usize,
    /// Whether [`PasswordRules`](crate::PasswordRules) asks Have I Been
    /// Pwned whether a new password is in a breach, as
    /// `passwords.uncompromised`. `None`, as it starts, asks in production
    /// (`APP_ENV=production`).
    pub uncompromised: Option<bool>,
    /// Whether a new password Have I Been Pwned couldn't be asked about is
    /// refused, as `passwords.refuse_unchecked`, rather than let through, as
    /// Laravel's check lets it. Only with the breach check on.
    pub refuse_unchecked: bool,
    /// Words to do with the application that a new password mustn't be made
    /// of, besides its `app.name`, as `passwords.context`.
    pub context: Vec<String>,
}

impl KeyringConfig {
    /// The visitor's IP address as Keyring sees it: what `client_ip_using`
    /// gives, or `Request::ip()`.
    pub fn client_ip(&self, request: &laravel::http::Request) -> std::net::IpAddr {
        self.client_ip_using
            .map_or_else(|| request.ip(), |client_ip| client_ip(request))
    }

    /// The request's IP address as Keyring keeps it: what
    /// `record_ips_using` gives, or the address itself.
    pub fn recorded_ip(&self, request: &laravel::http::Request) -> Option<String> {
        match self.record_ips_using {
            Some(record) => record(request),
            None => Some(self.client_ip(request).to_string()),
        }
    }
}

/// Changing the email address, as the PHP package's `email_changes`
/// section has it.
#[derive(Debug, Clone)]
pub struct EmailChanges {
    /// How long the new address (and the current one, when it has to) can
    /// confirm a change: 24 hours.
    pub confirmable_for: Duration,
    /// How long the old address can undo a change once it applied, and stays
    /// reserved for its owner: seven days.
    pub revertable_for: Duration,
    /// How long the account has to have had a second factor for a session
    /// that proved it to skip the current address's confirmation, and how
    /// far back an undo removes the sign-in methods added before the change
    /// was asked for: seven days.
    pub established_after: Duration,
    /// Whether a change that applies signs out the account's other sessions
    /// and gives the user a new remember token.
    pub sign_out_others: bool,
    /// How long a change that ended is kept before `keyring:prune` deletes
    /// it, as the PHP package's `keep_ended_for`: 30 days.
    pub keep_ended_for: Duration,
}

/// Changes to an account's sign-in methods, as the PHP package's
/// `authenticator_changes` section has them.
#[derive(Debug, Clone)]
pub struct AuthenticatorChanges {
    /// How long an account has to have had an authenticator before it's
    /// established: until then it doesn't raise what's asked of the user,
    /// and while one isn't, the account's established sign-in methods and
    /// recovery codes can't be removed, replaced or renamed (frozen). So
    /// for this long after one of those goes, too. Zero turns the freeze
    /// off, and with it the protection.
    pub established_after: Duration,
    /// Whether an established authenticator app's code may make one change
    /// to a frozen account, as a passkey or security key can. Its codes can
    /// be phished as they're typed, so it's off.
    pub skip_with_totp: bool,
}

/// The security log, as the PHP package's `security_log` section and
/// `Features::securityLog()` have it.
#[derive(Debug, Clone)]
pub struct SecurityLog {
    /// Whether entries are written to `keyring_events`, as
    /// `Features::securityLog()` turns it on. Off, each entry is a line in
    /// the application's log instead (a `tracing` event under the
    /// `keyring::security_log` target), so it's always recorded somewhere.
    pub enabled: bool,
    /// Where the application keeps a request's ID in Laravel for Rust's
    /// context (`laravel::context::add`), so a request's entries carry it.
    /// Without a value there, Keyring makes a UUID for the request and keeps
    /// it hidden. `None` leaves `request_id` empty.
    pub context_key: Option<String>,
    /// How many entries of one refused kind are written every
    /// `refusals_per` about one account, or from one IP address when the
    /// entry names nobody. The first one left out is a `refusals_limited`
    /// entry. `None` writes every one.
    pub refusals: Option<u32>,
    pub refusals_per: Duration,
    /// The entry types a sign in answers as "was this you?" alerts.
    pub alerts: Vec<String>,
    /// Types of the application's own that [`activity`](crate::security_log::activity)
    /// leaves out. Keyring's own types are never left out.
    pub unlisted: Vec<String>,
    /// How long entries are kept before `keyring:prune` deletes them: 180
    /// days.
    pub keep_for: Duration,
}

/// The security emails Keyring sends, each on unless it's turned off here,
/// as the PHP package's `Keyring::notifications()` turns one off with
/// `null`. A suspected clone is the one that starts off.
///
/// Every one is sent by a ported feature.
///
/// One kind's email can be the application's own, as the PHP package's
/// `Keyring::notifications()` takes a class of its own for a type:
///
/// ```no_run
/// use laravel::mail::Message;
/// use laravel_keyring::notifications::NoticeKind;
///
/// # fn configure() -> laravel::foundation::ApplicationBuilder {
/// laravel::Application::configure().with_config(|config, _| {
///     config
///         .section_mut::<laravel_keyring::KeyringConfig>()
///         .notifications
///         // Yours instead of Keyring's.
///         .mail(NoticeKind::NewDevice, |notice| {
///             Message::new()
///                 .subject("Was this you?")
///                 .text(format!("A new sign in, {}.", notice.when))
///         })
///         // Not sent.
///         .turn_off(NoticeKind::RecoveryCodeUsed)
///         // The one notice that starts off.
///         .turn_on(NoticeKind::CloneSuspected);
/// })
/// # }
/// ```
///
/// The emails the flows send (a reset link, a verification link, an emailed
/// code, the email to an address registered again and an email change's
/// three) can each be the application's own too, given what the email has
/// to say, such as [`reset_link`](Self::reset_link). They can't be turned
/// off: turn the flow off instead. See
/// [`notifications::ResetLink`](crate::notifications::ResetLink) and the
/// rest.
///
/// ```no_run
/// use laravel::mail::Message;
///
/// # fn configure() -> laravel::foundation::ApplicationBuilder {
/// laravel::Application::configure().with_config(|config, _| {
///     config
///         .section_mut::<laravel_keyring::KeyringConfig>()
///         .notifications
///         .reset_link(|link| {
///             Message::new()
///                 .subject("Reset your password")
///                 .text(format!("Good for {} minutes: {}", link.minutes, link.url))
///         });
/// })
/// # }
/// ```
#[derive(Clone)]
pub struct Notifications {
    pub new_device: bool,
    pub password_changed: bool,
    pub password_removed: bool,
    /// A reset's or change's action was stopped early, so the password may
    /// have changed: the ports' own notice, as the PHP package has no
    /// deadline.
    pub password_outcome_unknown: bool,
    pub authenticator_added: bool,
    pub authenticator_removed: bool,
    pub second_factor_failed: bool,
    pub recovery_code_used: bool,
    pub recovery_codes_generated: bool,
    pub suspicious_activity: bool,
    pub clone_suspected: bool,
    pub account_locked: bool,
    pub email_changed: bool,
    pub email_change_reverted: bool,
    /// The application's own email for every notice, in place of Keyring's,
    /// as the PHP package's `SecurityNotice::toMailUsing()`: given the
    /// notice, it returns the message. The recipient's address is added to
    /// it. A kind given its own email with [`mail`](Self::mail) goes by
    /// that instead.
    pub mail_using: Option<fn(&crate::notifications::SecurityNotice) -> laravel::mail::Message>,
    /// The application's own email for each kind it gave one, with
    /// [`mail`](Self::mail).
    pub(crate) mail_for: Vec<(crate::notifications::NoticeKind, MailNotice)>,
    /// The application's own flow emails, such as
    /// [`reset_link`](Self::reset_link).
    pub(crate) flow: crate::notifications::flow::FlowMail,
    /// What to call who each email is for, from
    /// [`greet_using`](Self::greet_using).
    pub(crate) greeter: Option<crate::notifications::greeting::Greeter>,
}

/// The application's own email for one kind of notice, for
/// [`Notifications::mail`].
pub type MailNotice = std::sync::Arc<
    dyn Fn(&crate::notifications::SecurityNotice) -> laravel::mail::Message + Send + Sync,
>;

impl Notifications {
    /// Whether the email of this type is on.
    pub fn enabled(&self, kind: crate::notifications::NoticeKind) -> bool {
        use crate::notifications::NoticeKind;

        match kind {
            NoticeKind::NewDevice => self.new_device,
            NoticeKind::PasswordChanged => self.password_changed,
            NoticeKind::PasswordRemoved => self.password_removed,
            NoticeKind::PasswordOutcomeUnknown => self.password_outcome_unknown,
            NoticeKind::AuthenticatorAdded => self.authenticator_added,
            NoticeKind::AuthenticatorRemoved => self.authenticator_removed,
            NoticeKind::SecondFactorFailed => self.second_factor_failed,
            NoticeKind::RecoveryCodeUsed => self.recovery_code_used,
            NoticeKind::RecoveryCodesGenerated => self.recovery_codes_generated,
            NoticeKind::SuspiciousActivity => self.suspicious_activity,
            NoticeKind::CloneSuspected => self.clone_suspected,
            NoticeKind::AccountLocked => self.account_locked,
            NoticeKind::EmailChanged => self.email_changed,
            NoticeKind::EmailChangeReverted => self.email_change_reverted,
        }
    }

    fn switch(&mut self, kind: crate::notifications::NoticeKind) -> &mut bool {
        use crate::notifications::NoticeKind;

        match kind {
            NoticeKind::NewDevice => &mut self.new_device,
            NoticeKind::PasswordChanged => &mut self.password_changed,
            NoticeKind::PasswordRemoved => &mut self.password_removed,
            NoticeKind::PasswordOutcomeUnknown => &mut self.password_outcome_unknown,
            NoticeKind::AuthenticatorAdded => &mut self.authenticator_added,
            NoticeKind::AuthenticatorRemoved => &mut self.authenticator_removed,
            NoticeKind::SecondFactorFailed => &mut self.second_factor_failed,
            NoticeKind::RecoveryCodeUsed => &mut self.recovery_code_used,
            NoticeKind::RecoveryCodesGenerated => &mut self.recovery_codes_generated,
            NoticeKind::SuspiciousActivity => &mut self.suspicious_activity,
            NoticeKind::CloneSuspected => &mut self.clone_suspected,
            NoticeKind::AccountLocked => &mut self.account_locked,
            NoticeKind::EmailChanged => &mut self.email_changed,
            NoticeKind::EmailChangeReverted => &mut self.email_change_reverted,
        }
    }

    /// Send this kind of notice, as listing it in the PHP package's
    /// `Keyring::notifications()` does: the way to turn on
    /// `clone_suspected`, the one that starts off.
    pub fn turn_on(&mut self, kind: crate::notifications::NoticeKind) -> &mut Self {
        *self.switch(kind) = true;
        self
    }

    /// Send none of this kind, as `null` for its type in the PHP package's
    /// `Keyring::notifications()`. The security log still has every event.
    pub fn turn_off(&mut self, kind: crate::notifications::NoticeKind) -> &mut Self {
        *self.switch(kind) = false;
        self
    }

    /// The application's own email for one kind of notice, in place of
    /// Keyring's, as the PHP package's `Keyring::notifications()` takes a
    /// class of the application's own for a type: given the notice, with
    /// everything Keyring's own email says, it returns the message, and the
    /// recipient's address is added to it. Giving one turns the kind on, as
    /// a class does, and a later one for the same kind replaces it. The
    /// others keep Keyring's email, or `mail_using`'s.
    ///
    /// The notice holds what users and browsers sent (a key's name, a user
    /// agent), so escape it in HTML, as [`SecurityNotice`](crate::notifications::SecurityNotice)
    /// says.
    pub fn mail(
        &mut self,
        kind: crate::notifications::NoticeKind,
        mail: impl Fn(&crate::notifications::SecurityNotice) -> laravel::mail::Message
        + Send
        + Sync
        + 'static,
    ) -> &mut Self {
        self.mail_for.retain(|(replaced, _)| *replaced != kind);
        self.mail_for.push((kind, std::sync::Arc::new(mail)));
        self.turn_on(kind)
    }

    /// The email for a notice: the application's own for its kind, else
    /// `mail_using`'s, else Keyring's.
    pub(crate) fn message(
        &self,
        notice: &crate::notifications::SecurityNotice,
    ) -> laravel::mail::Message {
        if let Some((_, mail)) = self.mail_for.iter().find(|(kind, _)| *kind == notice.kind) {
            return mail(notice);
        }

        match self.mail_using {
            Some(build) => build(notice),
            None => notice.message(),
        }
    }
}

impl std::fmt::Debug for Notifications {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Notifications")
            .field("new_device", &self.new_device)
            .field("password_changed", &self.password_changed)
            .field("password_removed", &self.password_removed)
            .field("password_outcome_unknown", &self.password_outcome_unknown)
            .field("authenticator_added", &self.authenticator_added)
            .field("authenticator_removed", &self.authenticator_removed)
            .field("second_factor_failed", &self.second_factor_failed)
            .field("recovery_code_used", &self.recovery_code_used)
            .field("recovery_codes_generated", &self.recovery_codes_generated)
            .field("suspicious_activity", &self.suspicious_activity)
            .field("clone_suspected", &self.clone_suspected)
            .field("account_locked", &self.account_locked)
            .field("email_changed", &self.email_changed)
            .field("email_change_reverted", &self.email_change_reverted)
            .field("mail_using", &self.mail_using.is_some())
            .field(
                "mail_for",
                &self
                    .mail_for
                    .iter()
                    .map(|(kind, _)| kind.key())
                    .collect::<Vec<_>>(),
            )
            .field("flow", &self.flow.replaced())
            .field("greeter", &self.greeter.is_some())
            .finish()
    }
}

/// The browsers each account signs in from, as the PHP package's `devices`
/// section has them, with `Features::devices()` on.
#[derive(Clone)]
pub struct Devices {
    /// The device cookie's name. `None` names it `known_device` over plain
    /// HTTP. Where the app is served over HTTPS (`APP_URL` or the session's
    /// `secure` setting says so) it's `__Host-known_device`, or
    /// `__Secure-known_device` when the session cookie is shared with
    /// subdomains (`session.domain`) or kept to a path other than `/`
    /// (`session.path`). Whatever its name, the cookie goes with the
    /// session cookie's domain and path, `/` when that's empty.
    pub cookie: Option<String>,
    /// How long the browser keeps the cookie: 400 days, the most browsers
    /// allow.
    pub cookie_lifetime: Duration,
    /// How many devices an account keeps. A new one past this takes the
    /// place of the one seen longest ago, which is signed out everywhere
    /// and forgotten. `None` for no limit.
    pub limit: Option<u32>,
    /// How long "don't ask again on this device" trusts a device for,
    /// counted from when it's given: 30 days. `None` never offers it. Trust
    /// does nothing on its own: a [policy closure](crate::policy) reads it,
    /// from `attempt.device()`.
    pub trust_for: Option<Duration>,
    /// How long a "this wasn't me" link works: 7 days.
    pub report_link_for: Duration,
    /// How long a signed-out device is kept before pruning forgets it: 30
    /// days.
    pub keep_revoked_for: Duration,
    /// How long a device nobody has signed in from is kept before pruning
    /// forgets it: 365 days.
    pub keep_unseen_for: Duration,
    /// What works out where a request comes from, as the PHP package's
    /// `devices.locator`: a device keeps the location it was last seen at,
    /// and the location risk signals go by it. `None`, the default, leaves
    /// every location unknown, as the PHP package's `NullLocator`.
    /// [`HeaderLocator`](crate::location::HeaderLocator) reads a proxy's
    /// headers.
    pub locator: Option<std::sync::Arc<dyn crate::location::LocatesIps>>,
    /// What names a browser from its user agent, in place of Keyring's own
    /// "Firefox on Windows": see [`describe_using`](Self::describe_using).
    pub(crate) describer: Option<DescribeDevices>,
}

/// Names a browser from its user agent, for [`Devices::describe_using`].
pub type DescribeDevices = std::sync::Arc<dyn Fn(&str) -> Option<String> + Send + Sync>;

impl Devices {
    /// Name devices your own way, with a real user agent parser say, in
    /// place of Keyring's "Firefox on Windows", as the PHP package's
    /// `Keyring::describeDevicesUsing()`. It's given the user agent, never
    /// an empty one, and returns the name, or `None` for one it can't name.
    /// [`describe_user_agent`](crate::describe_user_agent) is Keyring's own
    /// reading, to fall back on.
    ///
    /// The name is what a device, the sessions list, the security log and
    /// the security emails show, and the session's browser changing is a
    /// weak [risk signal](crate::risk::signals::SessionFingerprintChanged).
    /// It runs in the middle of a sign in, so one that panics is reported
    /// and gives no name, and a name longer than 255 characters is cut to
    /// fit, so neither fails the sign in. A panic is only caught where it
    /// unwinds: built with `panic = "abort"`, it stops the process, so
    /// return `None` rather than panic.
    ///
    /// ```no_run
    /// # fn configure() -> laravel::foundation::ApplicationBuilder {
    /// laravel::Application::configure().with_config(|config, _| {
    ///     config
    ///         .section_mut::<laravel_keyring::KeyringConfig>()
    ///         .devices
    ///         .describe_using(|agent| {
    ///             if agent.contains("MyApp/") {
    ///                 Some("MyApp".to_owned())
    ///             } else {
    ///                 laravel_keyring::describe_user_agent(agent)
    ///             }
    ///         });
    /// })
    /// # }
    /// ```
    pub fn describe_using(
        &mut self,
        describer: impl Fn(&str) -> Option<String> + Send + Sync + 'static,
    ) -> &mut Self {
        self.describer = Some(std::sync::Arc::new(describer));
        self
    }

    /// The describer the application gave, if any.
    pub(crate) fn describer(&self) -> Option<&DescribeDevices> {
        self.describer.as_ref()
    }
}

impl std::fmt::Debug for Devices {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Devices")
            .field("cookie", &self.cookie)
            .field("cookie_lifetime", &self.cookie_lifetime)
            .field("limit", &self.limit)
            .field("trust_for", &self.trust_for)
            .field("report_link_for", &self.report_link_for)
            .field("keep_revoked_for", &self.keep_revoked_for)
            .field("keep_unseen_for", &self.keep_unseen_for)
            .field("locator", &self.locator)
            .field("describer", &self.describer.is_some())
            .finish()
    }
}

/// Risk signals, as the PHP package's `risk` section and
/// `Keyring::risk()`.
#[derive(Debug, Clone)]
pub struct RiskSettings {
    /// The scores at which risk reaches each level.
    pub levels: RiskLevels,
    /// How recently an email address changed for
    /// [`RecentlyChangedRecovery`](crate::risk::signals::RecentlyChangedRecovery)
    /// to say so: 7 days.
    pub recent_change: Duration,
    /// The signals that run, as `Keyring::risk()->signals([...])` picks
    /// them: none until the application picks some.
    pub signals: Vec<std::sync::Arc<dyn crate::risk::Signal>>,
    /// What to do at each level, as `Keyring::risk()->respond()`. `None`
    /// answers with [`default_response`](crate::risk::default_response).
    pub respond: Option<fn(&crate::risk::Risk, crate::risk::Checkpoint) -> crate::risk::Action>,
}

/// The scores at which risk reaches each [`Level`](crate::risk::Level), as
/// the PHP package's `risk.levels`: 30, 60 and 90.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RiskLevels {
    pub medium: u32,
    pub high: u32,
    pub critical: u32,
}

impl Default for RiskLevels {
    fn default() -> Self {
        Self {
            medium: 30,
            high: 60,
            critical: 90,
        }
    }
}

/// How passkeys are checked, as the PHP package's `webauthn` section and
/// its `WebAuthn::passkeys()` factor have them.
#[derive(Debug, Clone)]
pub struct WebAuthn {
    /// The relying party ID passkeys are made for: a host, such as
    /// `example.com`. `None` takes `APP_URL`'s host, and `localhost` when
    /// there's none. `KEYRING_WEBAUTHN_RP_ID` sets it without code.
    pub relying_party_id: Option<String>,
    /// The origins a passkey's answer may come from, as full URLs. Empty
    /// takes `APP_URL`'s origin. One that isn't a full URL, or whose host the
    /// relying party ID isn't (or a parent domain of), stops the application
    /// booting.
    pub origins: Vec<String>,
    /// How long the browser waits for the user, sent as the options'
    /// `timeout`.
    pub timeout: Duration,
    /// How long the options of a sign in with a passkey alone can be
    /// answered for: never shorter than `timeout`, so a prompt that's still
    /// open isn't answered too late.
    pub login_options_for: Duration,
    /// Whether a passkey has to verify the user, with a PIN or biometric,
    /// as `WebAuthn::passkeys()` asks by default. With it off, as
    /// `requireUserVerification(false)` turns it off, a passkey that only
    /// checked the user was there counts as one factor, and the policy asks
    /// for another.
    pub require_user_verification: bool,
    /// Whether a passkey is only added when its attestation chains to one
    /// of `attestation_roots`, as `requireAttestation()`. Passkeys that sync
    /// rarely carry one.
    pub require_attestation: bool,
    /// The only models of passkey to add, by AAGUID, as `allowOnly()`. It
    /// needs `require_attestation`: an AAGUID nothing vouches for is only
    /// what the key says about itself, so the application stops booting
    /// without it.
    pub aaguids: Option<Vec<String>>,
    /// Security keys, the PHP package's `WebAuthn::securityKeys()`: a
    /// second factor that never signs in alone, under the `security-key`
    /// factor. `None`, as it starts, leaves the factor out.
    pub security_keys: Option<KeyProfile>,
    /// More WebAuthn factors that only come second, each under a key of its
    /// own, as the PHP package's `WebAuthn::securityKeys()->as('staff-key')`:
    /// a second kind of key with its own rules, say. Each is enrolled at
    /// `/user/authenticators/{key}` and answered on the challenge and confirm
    /// pages as security keys are. A key that isn't lowercase letters,
    /// digits and dashes, or that another factor has, stops the application
    /// booting. None to start.
    pub keys: Vec<KeyFactor>,
    /// More WebAuthn passkey factors that can sign in alone, each under a key
    /// of its own, as the PHP package's `WebAuthn::passkeys()->as('staff-passkey')`:
    /// a second kind of passkey with its own attestation or model rules, say.
    /// Each is enrolled at `/user/authenticators/{key}` as a discoverable
    /// passkey, signs in at `GET /login/{key}/options` and `POST /login/{key}`
    /// (and [`sign_in::attempt`](crate::sign_in::attempt) with
    /// [`SignInWith::Factor`](crate::sign_in::SignInWith::Factor)), and
    /// answers on the challenge and confirm pages. A key that isn't lowercase
    /// letters, digits and dashes, or that another factor has, stops the
    /// application booting. None to start.
    pub passkeys: Vec<KeyFactor>,
    /// The root certificates a key's attestation has to chain to, for a
    /// factor that asks for attestation: PEM certificates, trusted for
    /// every model, as the PHP package's `ConfiguredRoots`. Unused once
    /// `trusts` is set.
    pub attestation_roots: Vec<String>,
    /// Whose attestation to believe, model by model, in place of
    /// `attestation_roots`, as binding the PHP package's
    /// `TrustsAuthenticators`: from a FIDO Metadata Service blob kept up to
    /// date, say. `None` trusts `attestation_roots` for every model.
    pub trusts: Option<std::sync::Arc<dyn TrustsAuthenticators>>,
    /// The signatures keys may use, in order of preference: `ES256` and
    /// `EdDSA` by default, and `RS256` and the post-quantum `ML-DSA-44`,
    /// `ML-DSA-65` and `ML-DSA-87` (FIPS 204) once listed. With `RS256`, an
    /// RSA key shorter than `minimum_rsa_bits` is refused, and an ML-DSA key
    /// whose public key isn't as long as its algorithm's is refused always.
    pub algorithms: Vec<String>,
    /// The shortest RSA key RS256 takes, in bits: never under 2048.
    pub minimum_rsa_bits: usize,
}

/// Says whose attestation to believe, as the PHP package's
/// `TrustsAuthenticators`: the roots each model's attestation may chain
/// to, so trusting several makers doesn't let one certify another's
/// AAGUID. Give one to `webauthn.trusts`.
///
/// ```no_run
/// use std::sync::Arc;
/// use laravel_keyring::config::TrustsAuthenticators;
///
/// #[derive(Debug)]
/// struct ModelRoots;
///
/// impl TrustsAuthenticators for ModelRoots {
///     fn roots(&self, aaguid: &str) -> Vec<String> {
///         match aaguid {
///             "2fc0579f-8113-47ea-b116-bb5a8db9202a" => {
///                 std::fs::read_to_string("storage/attestation/yubico-fido-root-ca.pem")
///                     .into_iter()
///                     .collect()
///             }
///             _ => Vec::new(),
///         }
///     }
/// }
///
/// # fn configure() -> laravel::foundation::ApplicationBuilder {
/// laravel::Application::configure().with_config(|config, _| {
///     config.section_mut::<laravel_keyring::KeyringConfig>().webauthn.trusts =
///         Some(Arc::new(ModelRoots));
/// })
/// # }
/// ```
pub trait TrustsAuthenticators: std::fmt::Debug + Send + Sync + 'static {
    /// The root certificates a model's attestation may chain to, by its
    /// AAGUID in lowercase with dashes: each a PEM certificate (or several),
    /// or the bare base64 a metadata statement lists in
    /// `attestationRootCertificates`. None when the model isn't trusted, or
    /// no longer is, which refuses it. Keys that only speak U2F have no
    /// AAGUID and ask with all zeros.
    fn roots(&self, aaguid: &str) -> Vec<String>;
}

/// How a WebAuthn factor other than passkeys asks for keys: the PHP
/// package's `Profile`, for `WebAuthn::securityKeys()`.
#[derive(Debug, Clone)]
pub struct KeyProfile {
    /// Whether a key has to verify the user, with a PIN or biometric. Off,
    /// as security keys start, the key is asked to if it can, and only
    /// counts as something the user is when it did.
    pub require_user_verification: bool,
    /// Whether a key is only added when its attestation chains to one of
    /// `webauthn.attestation_roots`.
    pub require_attestation: bool,
    /// The only models to add, by AAGUID. Needs `require_attestation`.
    pub aaguids: Option<Vec<String>>,
}

/// A WebAuthn factor of [`WebAuthn::keys`], under its own key.
///
/// ```no_run
/// # fn configure() -> laravel::foundation::ApplicationBuilder {
/// use laravel_keyring::config::{KeyFactor, KeyProfile};
///
/// laravel::Application::configure().with_config(|config, _| {
///     config.section_mut::<laravel_keyring::KeyringConfig>().webauthn.keys.push(KeyFactor::new(
///         "staff-key",
///         KeyProfile {
///             require_attestation: true,
///             ..KeyProfile::security_keys()
///         },
///     ));
/// })
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct KeyFactor {
    /// Its key, as the routes and `keyring_authenticators.factor` have it.
    pub key: String,
    /// How it asks for keys.
    pub profile: KeyProfile,
}

impl KeyFactor {
    pub fn new(key: impl Into<String>, profile: KeyProfile) -> Self {
        Self {
            key: key.into(),
            profile,
        }
    }
}

impl KeyProfile {
    /// Security keys as `WebAuthn::securityKeys()` sets them up.
    pub fn security_keys() -> Self {
        Self {
            require_user_verification: false,
            require_attestation: false,
            aaguids: None,
        }
    }

    /// Passkeys as `WebAuthn::passkeys()` sets them up: user verification
    /// required, no attestation.
    pub fn passkeys() -> Self {
        Self {
            require_user_verification: true,
            require_attestation: false,
            aaguids: None,
        }
    }
}

impl KeyringConfig {
    /// Whether the factor is one this application has, as the PHP
    /// package's registered factors: the ones `factors` keeps, security keys
    /// once `webauthn.security_keys` is set, emailed codes once
    /// `email_codes` is, and a factor of the application's own once it's
    /// given to the provider.
    pub(crate) fn registers(&self, factor: &crate::login::Factor) -> bool {
        match factor {
            crate::login::Factor::Other(_) => false,
            crate::login::Factor::Password => self.factors.password,
            crate::login::Factor::Totp => self.factors.totp.is_some(),
            crate::login::Factor::Recovery => self.factors.recovery_codes.is_some(),
            crate::login::Factor::Passkey => self.factors.passkeys,
            crate::login::Factor::SecurityKey => self.webauthn.security_keys.is_some(),
            crate::login::Factor::Key(key) => {
                self.webauthn.keys.iter().any(|keys| &keys.key == key)
                    || self.webauthn.passkeys.iter().any(|keys| &keys.key == key)
            }
            crate::login::Factor::EmailCode => self.email_codes.is_some(),
            // Also without a provider left: a link is at one that's gone then,
            // as it is in the PHP package, and keeps nobody out.
            crate::login::Factor::Sso => self.features.sso,
            crate::login::Factor::Code(key) => self
                .code_factors
                .iter()
                .any(|settings| &settings.key == key),
            crate::login::Factor::Primary(key) => self
                .primary_factors
                .iter()
                .any(|settings| &settings.key == key),
            crate::login::Factor::Second(key) => self
                .second_factors
                .iter()
                .any(|settings| &settings.key == key),
        }
    }
}

/// Which of Keyring's own factors the application has, as the PHP
/// package's `Keyring::factors([...])` names them, with each one's options.
/// One that's off is gone everywhere, as a factor the PHP package doesn't
/// register is: its routes answer `404`, it isn't offered or enrolled, and a
/// user who still has one of its authenticators can't sign in until it's
/// back, since skipping it would let them through on less.
///
/// ```no_run
/// # fn configure() -> laravel::foundation::ApplicationBuilder {
/// use laravel_keyring::config::{Totp, TotpAlgorithm};
///
/// laravel::Application::configure().with_config(|config, _| {
///     let factors = &mut config.section_mut::<laravel_keyring::KeyringConfig>().factors;
///
///     // Passkeys and authenticator apps, and no password.
///     factors.password = false;
///     factors.totp = Some(Totp {
///         window: 0,
///         issuer: Some("Acme Staff".into()),
///         algorithm: TotpAlgorithm::Sha256,
///     });
/// })
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct Factors {
    /// The password, the PHP package's `Password`. Off, `POST /login`,
    /// `PUT` and `DELETE /user/password` and the reset routes answer `404`,
    /// the login page offers no reset, nobody's password signs them in or
    /// answers a challenge, though the users table keeps it, and nobody is
    /// held until they change it. Registration then takes no password, and
    /// needs [`EmailCodes::as_sign_in`] for new users to sign in with.
    pub password: bool,
    /// Authenticator apps, the PHP package's `Totp`. `None` leaves them out.
    pub totp: Option<Totp>,
    /// Recovery codes, the PHP package's `RecoveryCodes`. `None` leaves them
    /// out: a user's first second factor then comes without a set.
    pub recovery_codes: Option<RecoveryCodes>,
    /// Passkeys, the PHP package's `WebAuthn::passkeys()`, set up in
    /// `webauthn`. Off, `/login/passkey` and its options answer `404`.
    pub passkeys: bool,
}

impl Default for Factors {
    fn default() -> Self {
        Self {
            password: true,
            totp: Some(Totp::default()),
            recovery_codes: Some(RecoveryCodes::default()),
            passkeys: true,
        }
    }
}

/// Authenticator apps (RFC 6238), as the PHP package's `Totp` factor takes
/// its `window`, `issuer` and `algorithm`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Totp {
    /// How many 30 second steps either side of now a code may be from: 1
    /// takes the step before and after as well, for a clock that's a little
    /// off, and 0 only the current step's, as OWASP ASVS 5.0.0 (6.5.5)
    /// asks. Anything wider stops the application booting.
    pub window: u8,
    /// The name an app lists the account under, in the `otpauth://` URL.
    /// `None` takes the application's name (`app.name`).
    pub issuer: Option<String>,
    /// The digest new apps make their codes with. An app already set up
    /// keeps the one it was shown.
    pub algorithm: TotpAlgorithm,
}

impl Default for Totp {
    fn default() -> Self {
        Self {
            window: 1,
            issuer: None,
            algorithm: TotpAlgorithm::Sha1,
        }
    }
}

/// The digests RFC 6238 lets a code be made with, as the PHP package's
/// `Totp` takes `sha1`, `sha256` and `sha512`. SHA-1 is the default, as some
/// popular apps ignore any other.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TotpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}

impl TotpAlgorithm {
    /// Its name, as an authenticator's `meta` keeps it: `sha1`, `sha256` or
    /// `sha512`.
    pub fn key(self) -> &'static str {
        match self {
            Self::Sha1 => "sha1",
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }
}

/// Recovery codes, as the PHP package's `RecoveryCodes` takes its `count`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryCodes {
    /// How many codes a set has: eight unless it's changed, and at least
    /// one, or the application stops booting.
    pub count: usize,
}

impl Default for RecoveryCodes {
    fn default() -> Self {
        Self { count: 8 }
    }
}

/// Emailed codes, as the PHP package's `EmailCode::asExtraStep()` sets them
/// up: eight digits, good for ten minutes and five wrong guesses, unless
/// they're changed. Six digits is the fewest and ten minutes the longest
/// Keyring takes (OWASP ASVS 5.0.0, 6.5.4 and 6.5.5): anything outside
/// those stops the application booting.
///
/// ```no_run
/// # fn configure() -> laravel::foundation::ApplicationBuilder {
/// use laravel_keyring::config::EmailCodes;
///
/// laravel::Application::configure().with_config(|config, _| {
///     config.section_mut::<laravel_keyring::KeyringConfig>().email_codes = Some(EmailCodes {
///         length: 6,
///         ..EmailCodes::as_extra_step()
///     });
/// })
/// # }
/// ```
#[derive(Debug, Clone)]
pub struct EmailCodes {
    /// Digits in each code, 6 or more.
    pub length: u32,
    /// How long a code stays good, ten minutes at most.
    pub expire_after: Duration,
    /// Wrong guesses allowed per sign in, step-up or enrollment, however
    /// many codes it sends.
    pub max_guesses: u32,
    /// The application's own email for the code, in place of Keyring's, as
    /// the PHP package's `Keyring::notifications(['verification_code' =>
    /// ...])`: given the code, it returns the message. The recipient's
    /// address is added to it. Never log the code. One given with
    /// [`Notifications::verification_code`], which can capture what it
    /// needs, goes before this.
    pub mail_using: Option<fn(&crate::notifications::VerificationCode) -> laravel::mail::Message>,
    /// Whether a sign in's email also carries a "Sign in" button beside the
    /// code, as the PHP package's `withLink()`. Off unless it's set.
    pub link: bool,
    /// Whether the codes sign users in on their own, in place of a
    /// password, as the PHP package's `EmailCode::asSignIn()`, rather than
    /// being a step beside one. See [`EmailCodes::as_sign_in`].
    pub sign_in: bool,
}

impl EmailCodes {
    /// Emailed codes as a step beside the password, knowing a password and
    /// a code is still AAL1: the PHP package's `EmailCode::asExtraStep()`.
    pub fn as_extra_step() -> Self {
        Self {
            length: 8,
            expire_after: Duration::from_secs(10 * 60),
            max_guesses: 5,
            mail_using: None,
            link: false,
            sign_in: false,
        }
    }

    /// Emailed codes that sign users in on their own, as the PHP package's
    /// `EmailCode::asSignIn()`: `POST /login/email-code/send` mails a code
    /// to the address typed, and `POST /login/email-code` signs in with it.
    /// Every user has the factor, without adding it. NIST doesn't take email
    /// as an authenticator, so it's never a factor: alone it's AAL1,
    /// standing in for the password the inbox could reset, and beside a
    /// factor only that factor counts. The same limits as
    /// [`as_extra_step`](Self::as_extra_step).
    pub fn as_sign_in() -> Self {
        Self {
            sign_in: true,
            ..Self::as_extra_step()
        }
    }

    /// Put a button beside the code in the sign-in email, as the PHP
    /// package's `withLink()`. Pressed in the browser that's signing in, it
    /// does what typing the code would. Opened anywhere else, it asks for
    /// the code from the email to be typed where the sign in started.
    /// Step-up and enrollment emails carry the code alone.
    #[must_use]
    pub fn with_link(mut self) -> Self {
        self.link = true;
        self
    }

    /// Whether the sign-in email carries the link, so its routes are there.
    pub(crate) fn sends_links(config: &KeyringConfig) -> bool {
        config.email_codes.as_ref().is_some_and(|email| email.link)
    }

    /// Whether the codes sign users in on their own
    /// ([`as_sign_in`](Self::as_sign_in)), so the email sign-in routes are
    /// there.
    pub(crate) fn signs_in(config: &KeyringConfig) -> bool {
        config
            .email_codes
            .as_ref()
            .is_some_and(|email| email.sign_in)
    }

    /// The same, from the application's config, or `false` outside an
    /// application, as a proof's categories are asked anywhere.
    pub(crate) fn signs_in_now() -> bool {
        laravel::context::Context::current().is_some()
            && laravel::config()
                .get::<KeyringConfig>()
                .is_some_and(Self::signs_in)
    }
}

impl WebAuthn {
    /// How the factor asks for keys, or `None` for a factor that isn't a
    /// key, or security keys while they're off.
    pub(crate) fn profile(&self, factor: &crate::login::Factor) -> Option<KeyProfile> {
        match factor {
            crate::login::Factor::Passkey => Some(KeyProfile {
                require_user_verification: self.require_user_verification,
                require_attestation: self.require_attestation,
                aaguids: self.aaguids.clone(),
            }),
            crate::login::Factor::SecurityKey => self.security_keys.clone(),
            crate::login::Factor::Key(key) => self
                .keys
                .iter()
                .chain(self.passkeys.iter())
                .find(|keys| &keys.key == key)
                .map(|keys| keys.profile.clone()),
            _ => None,
        }
    }

    /// Whether the factor is a discoverable passkey factor that can sign in
    /// alone: the built-in `passkey` or one of `webauthn.passkeys`.
    pub(crate) fn is_passkey(&self, factor: &crate::login::Factor) -> bool {
        match factor {
            crate::login::Factor::Passkey => true,
            crate::login::Factor::Key(key) => self.passkeys.iter().any(|keys| &keys.key == key),
            _ => false,
        }
    }
}

/// The rate limits on signing in, as the PHP package's `limits` section has
/// them.
///
/// Browsers the account has signed in from, known by the device cookie,
/// count apart from everyone else's: a minute's attempts of their own, and
/// of the failures in a row the rest may only make `consecutive_elsewhere`,
/// so someone guessing elsewhere can't use the whole cap up for the owner.
#[derive(Debug, Clone)]
pub struct Limits {
    /// Sign-in attempts a minute for one account, and for one username as
    /// typed. Every attempt counts.
    pub per_account: u32,
    /// Sign-in attempts a minute from one IP address. `None` for no limit.
    pub per_ip: Option<u32>,
    /// Failures in a row on an account's password, however slowly they
    /// come: 100 is the most NIST SP 800-63B-4 allows. Kept in the
    /// `keyring_failure_counts` table, and at the cap the password is
    /// refused until the count is cleared. `None` for no cap.
    pub consecutive: Option<u32>,
    /// How many of those failures in a row browsers the account hasn't
    /// signed in from may make, which keeps the rest for the owner's own.
    /// `None` lets them make all of them.
    pub consecutive_elsewhere: Option<u32>,
    /// How long a username's own failures in a row are remembered after the
    /// first, in the cache: a name nobody has has no row to count them in.
    pub remember_names_for: Duration,
    /// Each lockout lasts twice as long as the one before, up to this.
    pub longest_lock: Duration,
    /// The longest lockout of a whole IP address, so one person can't keep
    /// everyone on it out for long.
    pub longest_ip_lock: Duration,
    /// With this many lockouts in a day, an account is refused as it would
    /// be at the cap of failures in a row. `None` never holds one.
    pub lock_after: Option<u32>,
    /// Requests a minute from one IP address for the options of a sign in
    /// with a passkey alone, the PHP package's `keyring-login-options`
    /// limiter. The login page asks for them on every load, so it's well
    /// above `per_ip`. `None` for no limit.
    pub login_options: Option<u32>,
    /// Requests a minute from one IP address to an identity provider's
    /// server-to-server notifications route, the PHP package's
    /// `keyring-provider-notifications` limiter, six hundred a minute: they
    /// come from a few of the provider's addresses for every user it has.
    /// `None` for no limit.
    pub provider_notifications: Option<u32>,
    /// Signing out everywhere else a minute from one session, kept across
    /// the records it moves to: the PHP package's `keyring-session-changes`
    /// limiter, six a minute. A request on a session that has ended draws
    /// on one count of this many for all such sessions of the user's.
    /// `None` for no limit.
    pub session_changes: Option<u32>,
    /// The same a minute from all the user's sessions together, thirty, so
    /// signing in again and again doesn't buy more. `None` for no limit.
    pub session_changes_per_user: Option<u32>,
    /// How many security emails of one kind an account gets every
    /// `notices_per`, however often the event comes, so nobody can make the
    /// application mail one person without end. The security log still has
    /// every one. `None` for no limit.
    pub notices: Option<u32>,
    pub notices_per: Duration,
    /// How many codes an account can be sent for one factor every
    /// `codes_per`, counted across sign ins, step-ups and enrollments, so
    /// starting again doesn't buy more: the PHP package's `limits.codes`.
    pub codes: u32,
    pub codes_per: Duration,
    /// Requests a minute to Keyring's form routes (verifying an email
    /// address, sending another link, beginning and confirming an
    /// authenticator, a proof's options, removing an authenticator, asking
    /// for, confirming and undoing an email change, reporting a device,
    /// starting an impersonation) from one signed-in user: the signed-in half of the PHP package's `keyring`
    /// limiter, six a minute, which the PHP package doesn't put on beginning.
    /// `None` for no limit.
    pub forms: Option<u32>,
    /// The same from one IP address while signed out (registering, asking
    /// for a reset link or an emailed sign-in code, resetting the
    /// password): the other half of the `keyring` limiter, six a minute.
    /// `None` for no limit.
    pub guest_forms: Option<u32>,
    /// Opening an emailed link's page (the email verification link's, an
    /// email change's, a device report's and an emailed code's sign-in
    /// link's), from one IP address: the PHP package's `keyring-pages`
    /// limiter, sixty a minute. `None` for no limit.
    pub pages: Option<u32>,
}

/// How long a signed-in session lasts in Keyring's registry.
#[derive(Debug, Clone)]
pub struct Sessions {
    /// Where the registry keeps its records, as the PHP package's
    /// `sessions.driver`: `"database"`, the default, a table
    /// ([`DatabaseSessionRegistry`](crate::registry::DatabaseSessionRegistry));
    /// `"cache"`, a cache store
    /// ([`CacheSessionRegistry`](crate::registry::CacheSessionRegistry)); or
    /// the name of one of the application's own, given to
    /// [`extend`](Self::extend). `KEYRING_SESSION_DRIVER` sets it. Any other
    /// name fails every request that reads the registry.
    pub driver: String,
    /// The database connection the `"database"` driver's table is on, by
    /// name: `None`, the default, for the default connection.
    pub connection: Option<String>,
    /// The `"database"` driver's table: `keyring_sessions`. Keyring's
    /// migrations create `keyring_sessions` on the default connection, as
    /// the PHP package's do; a table under another name, or on another
    /// connection, is the application's to create, with the same columns.
    pub table: String,
    /// The cache store the `"cache"` driver keeps its records in, by name:
    /// `None`, the default, for the default store. Use one every server
    /// shares that keeps what it's given: if the cache is cleared, everyone
    /// is signed out.
    pub store: Option<String>,
    /// The application's own drivers, by name: see [`extend`](Self::extend).
    pub(crate) drivers: crate::registry::Drivers,
    /// After this long unused, the session ends.
    pub idle: Duration,
    /// This long after sign in, the session ends however it's used.
    pub absolute: Duration,
    /// Each assurance level's own clock, as the PHP package's
    /// `sessions.levels`: a level only counts what was proved within its
    /// `absolute`, and going unused past its `idle` lapses it until the user
    /// proves every factor for it again. The session carries on at whatever
    /// level is left. AAL1 goes by `idle` and `absolute` above.
    pub levels: Levels,
    /// Whether a session ends once the level it signed in at lapses, rather
    /// than carrying on at a lower one, as NIST SP 800-63B-4 (Sec. 5.2) has
    /// it: the PHP package's `sessions.end_on_lapse`.
    pub end_on_lapse: bool,
    /// After this long unused, a session that ticked "remember me" ends, in
    /// place of `idle`: 14 days.
    pub remember_idle: Duration,
    /// The name of the cookie that ties "remember me" to the session it was
    /// ticked for. `None` names it `remembered_session`, prefixed over HTTPS
    /// as the device cookie is.
    pub remember_cookie: Option<String>,
    /// For how long after "remember me" brings a session back the browser's
    /// other requests, sent with the one that used its cookie, join the same
    /// session: 10 seconds.
    pub remember_grace: Duration,
    /// Pages that also serve guests, as the PHP package's
    /// `sessions.continue_as_guest`: a `GET` page visit (not a JSON request)
    /// to one of these paths whose session ended is redirected back to the
    /// URL it asked for, with the `signed-out` status flashed, so it's asked
    /// for again as a guest, rather than sent to log in. Paths, where the PHP
    /// package's option names routes: a trailing `*` matches any path that
    /// starts with what comes before it, as `password_change_except` does.
    /// One of Keyring's own pages is listed by its path under `prefix`.
    /// An empty entry leaves the whole list out, as the PHP package ignores
    /// a list with anything but non-empty names in it. Empty, as it starts,
    /// for none.
    pub continue_as_guest: Vec<String>,
    /// Routes of the application's own that take the session lock, as
    /// Laravel's `->block()` on a route: a method and the route's URI as it
    /// was registered, such as `(Method::POST, "/admin/users/{user}/impersonate")`.
    /// [`BlockSession`](crate::http::BlockSession) takes the lock ahead of
    /// `StartSession` for these as for Keyring's own, so two requests with
    /// one session ID run one after the other. Put a route that calls
    /// [`impersonation::impersonate()`](crate::impersonation::impersonate)
    /// here. Empty, as it starts.
    pub block: Vec<(laravel::http::Method, String)>,
    /// How often `keyring:sweep` runs, as the PHP package's
    /// `sessions.sweep_every`: it ends sessions that timed out with no
    /// request to end them, and announces again any ended session whose
    /// announcement was lost. `None`, as it starts, leaves it off; the
    /// provider schedules it when it's set. Under a minute is a minute, and
    /// longer than 12 hours is 12 hours, so a lost announcement is tried
    /// within the day it's tried for. Zero leaves it off.
    pub sweep_every: Option<Duration>,
    /// How many ended sessions one run of the sweep announces again at
    /// most, and how many timed-out ones it ends at most: 1000. Zero is the
    /// default, and more than 10,000 is 10,000.
    pub sweep_limit: usize,
    /// How many sessions an account can have at once, as the PHP package's
    /// `sessions.max`: a sign in beyond that still succeeds, and ends the
    /// account's session that has gone unused longest (one that has idled
    /// out first), announced with the reason `session_limit`. Sessions
    /// someone is impersonating the user in neither count nor end. Refusing
    /// the sign in instead would let whoever holds an account's sessions
    /// keep its owner out. `Some(100)`, as it starts: twice `devices.limit`,
    /// room for each device's session in use and one left behind. `None`
    /// for no limit; `Some(0)` is taken as `Some(1)`.
    pub max: Option<u32>,
    /// Whether the provider adds Keyring's session middleware to the end
    /// of the `web` group, as the PHP package's `sessions.middleware`:
    /// [`AuthenticateSession`](crate::http::AuthenticateSession), then
    /// [`RequirePasswordChange`](crate::http::RequirePasswordChange).
    /// `true`, as it starts. With `false`, add both yourself, in that
    /// order, wherever signed-in requests come, and to Keyring's own
    /// routes too, `POST /logout` above all: without the first, a session
    /// ended elsewhere stays signed in, and without the second, a user held
    /// for a new password goes where they like. Keyring's own routes refuse
    /// to run without `AuthenticateSession`, with an error that names it.
    ///
    /// ```no_run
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
    /// use laravel_keyring::KeyringConfig;
    /// use laravel_keyring::http::{AuthenticateSession, RequirePasswordChange};
    ///
    /// laravel::Application::configure()
    ///     .with_config(|config, _| {
    ///         config.section_mut::<KeyringConfig>().sessions.middleware = false;
    ///     })
    ///     .with_middleware(|middleware, _| {
    ///         middleware.web(|web| {
    ///             web.append(AuthenticateSession::<Users>::new());
    ///             web.append(RequirePasswordChange::<Users>::new());
    ///         });
    ///     });
    /// ```
    pub middleware: bool,
}

impl Sessions {
    /// Register a session registry driver of the application's own under a
    /// name, as the PHP package's `SessionRegistryManager::extend()`, for
    /// [`driver`](Self::driver) to pick. One under the name of Keyring's own
    /// (`"database"` or `"cache"`) is used in its place. Its sessions are
    /// announced as they end, as Keyring's are. See
    /// [`registry`](crate::registry) for writing one.
    pub fn extend(
        &mut self,
        name: impl Into<String>,
        registry: impl crate::registry::SessionRegistry,
    ) -> &mut Self {
        self.drivers
            .insert(name.into(), std::sync::Arc::new(registry));
        self
    }
}

/// The clocks of the levels above AAL1.
#[derive(Debug, Clone)]
pub struct Levels {
    pub aal2: LevelTimeouts,
    pub aal3: LevelTimeouts,
}

/// How long one level lasts.
#[derive(Debug, Clone)]
pub struct LevelTimeouts {
    /// Unused this long, the level lapses. `None` takes the session's.
    pub idle: Option<Duration>,
    /// What was proved longer ago than this stops counting toward it.
    /// `None` takes the session's.
    pub absolute: Option<Duration>,
}

impl Sessions {
    /// How long the level may go unused, in seconds: its own, else the
    /// session's.
    pub(crate) fn idle_for(&self, level: u8) -> i64 {
        let idle = match level {
            2 => self.levels.aal2.idle,
            3 => self.levels.aal3.idle,
            _ => None,
        };

        seconds(idle.unwrap_or(self.idle))
    }

    /// How long what's proved counts toward the level, in seconds: its own,
    /// else the session's.
    pub(crate) fn absolute_for(&self, level: u8) -> i64 {
        let absolute = match level {
            2 => self.levels.aal2.absolute,
            3 => self.levels.aal3.absolute,
            _ => None,
        };

        seconds(absolute.unwrap_or(self.absolute))
    }
}

fn seconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

impl KeyringConfig {
    /// The defaults, as config/keyring.php has them. `KEYRING_HOME` changes
    /// the redirect, and `KEYRING_SESSION_USER_TYPE` the sessions' user
    /// type, without code.
    pub fn from_env(env: &Env) -> Self {
        let connection = env
            .get::<String>("DB_CONNECTION")
            .unwrap_or_else(|| "postgres".to_owned());

        Self {
            home: env
                .get("KEYRING_HOME")
                .unwrap_or_else(|| "/dashboard".to_owned()),
            routes: true,
            prefix: String::new(),
            domain: None,
            username: "email".to_owned(),
            guard: "web".to_owned(),
            authenticatable_type: "App\\Models\\User".to_owned(),
            session_user_type: env
                .get("KEYRING_SESSION_USER_TYPE")
                .unwrap_or_else(|| format!("{connection}:users")),
            timebox: Duration::from_millis(500),
            limits: Limits {
                per_account: 5,
                per_ip: Some(20),
                consecutive: Some(100),
                consecutive_elsewhere: Some(80),
                remember_names_for: Duration::from_secs(30 * 24 * 60 * 60),
                longest_lock: Duration::from_secs(24 * 60 * 60),
                longest_ip_lock: Duration::from_secs(15 * 60),
                lock_after: None,
                login_options: Some(60),
                provider_notifications: Some(600),
                session_changes: Some(6),
                session_changes_per_user: Some(30),
                notices: Some(5),
                notices_per: Duration::from_secs(60 * 60),
                codes: 3,
                codes_per: Duration::from_secs(10 * 60),
                forms: Some(6),
                guest_forms: Some(6),
                pages: Some(60),
            },
            sessions: Sessions {
                driver: env
                    .get::<String>("KEYRING_SESSION_DRIVER")
                    .unwrap_or_else(|| "database".to_owned()),
                connection: None,
                table: "keyring_sessions".to_owned(),
                store: None,
                drivers: crate::registry::Drivers::default(),
                idle: Duration::from_secs(2 * 60 * 60),
                absolute: Duration::from_secs(30 * 24 * 60 * 60),
                levels: Levels {
                    aal2: LevelTimeouts {
                        idle: Some(Duration::from_secs(60 * 60)),
                        absolute: Some(Duration::from_secs(24 * 60 * 60)),
                    },
                    aal3: LevelTimeouts {
                        idle: Some(Duration::from_secs(15 * 60)),
                        absolute: Some(Duration::from_secs(12 * 60 * 60)),
                    },
                },
                end_on_lapse: false,
                remember_idle: Duration::from_secs(14 * 24 * 60 * 60),
                remember_cookie: None,
                remember_grace: Duration::from_secs(10),
                continue_as_guest: Vec::new(),
                block: Vec::new(),
                sweep_every: None,
                sweep_limit: 1000,
                max: Some(100),
                middleware: true,
            },
            pending_logins: Duration::from_secs(10 * 60),
            factors: Factors::default(),
            email_codes: None,
            code_factors: Vec::new(),
            primary_factors: Vec::new(),
            second_factors: Vec::new(),
            webauthn: WebAuthn {
                relying_party_id: env.get("KEYRING_WEBAUTHN_RP_ID"),
                origins: Vec::new(),
                timeout: Duration::from_secs(60),
                login_options_for: Duration::from_secs(5 * 60),
                require_user_verification: true,
                require_attestation: false,
                aaguids: None,
                security_keys: None,
                keys: Vec::new(),
                passkeys: Vec::new(),
                attestation_roots: Vec::new(),
                trusts: None,
                algorithms: vec!["ES256".to_owned(), "EdDSA".to_owned()],
                minimum_rsa_bits: 2048,
            },
            devices: Devices {
                cookie: None,
                cookie_lifetime: Duration::from_secs(400 * 24 * 60 * 60),
                limit: Some(50),
                trust_for: Some(Duration::from_secs(30 * 24 * 60 * 60)),
                report_link_for: Duration::from_secs(7 * 24 * 60 * 60),
                keep_revoked_for: Duration::from_secs(30 * 24 * 60 * 60),
                keep_unseen_for: Duration::from_secs(365 * 24 * 60 * 60),
                locator: None,
                describer: None,
            },
            risk: RiskSettings {
                levels: RiskLevels::default(),
                recent_change: Duration::from_secs(7 * 24 * 60 * 60),
                signals: Vec::new(),
                respond: None,
            },
            changes_fresh_for: Some(Duration::from_secs(15 * 60)),
            security_log: SecurityLog {
                enabled: true,
                context_key: Some("trace_id".to_owned()),
                refusals: Some(20),
                refusals_per: Duration::from_secs(60 * 60),
                alerts: [
                    "second_factor_failed",
                    "device_reported",
                    "email_change_reverted",
                    "clone_suspected",
                    "remember_me_reused",
                    "session_contested",
                ]
                .map(str::to_owned)
                .to_vec(),
                unlisted: Vec::new(),
                keep_for: Duration::from_secs(180 * 24 * 60 * 60),
            },
            notifications: Notifications {
                new_device: true,
                password_changed: true,
                password_removed: true,
                password_outcome_unknown: true,
                authenticator_added: true,
                authenticator_removed: true,
                second_factor_failed: true,
                recovery_code_used: true,
                recovery_codes_generated: true,
                suspicious_activity: true,
                clone_suspected: false,
                account_locked: true,
                email_changed: true,
                email_change_reverted: true,
                mail_using: None,
                mail_for: Vec::new(),
                flow: Default::default(),
                greeter: None,
            },
            support_contact: None,
            authenticators_url: None,
            record_ips_using: None,
            client_ip_using: None,
            policy: crate::Requirement::aal2().if_enrolled(),
            authenticator_changes: AuthenticatorChanges {
                established_after: Duration::from_secs(7 * 24 * 60 * 60),
                skip_with_totp: false,
            },
            enrollments: Duration::from_secs(15 * 60),
            features: Features::default(),
            email: "email".to_owned(),
            registration: Registration::default(),
            passwords: Passwords {
                expire: Duration::from_secs(60 * 60),
                throttle: Duration::from_secs(60),
                min_with_mfa: 8,
                min_without_mfa: 15,
                max: 128,
                uncompromised: None,
                refuse_unchecked: false,
                context: Vec::new(),
            },
            verification_expire: Duration::from_secs(60 * 60),
            password_change_url: None,
            password_change_except: Vec::new(),
            enrollment_url: None,
            enrollment_except: Vec::new(),
            pages: Pages::default(),
            responses: Responses::default(),
            email_changes: EmailChanges {
                confirmable_for: Duration::from_secs(24 * 60 * 60),
                revertable_for: Duration::from_secs(7 * 24 * 60 * 60),
                established_after: Duration::from_secs(7 * 24 * 60 * 60),
                sign_out_others: true,
                keep_ended_for: Duration::from_secs(30 * 24 * 60 * 60),
            },
            protected: Vec::new(),
            sso: crate::sso::SsoConfig::default(),
            impersonation: Impersonation::default(),
            last_login_method: LastLoginMethod::default(),
            prune_at: Some("03:00".to_owned()),
        }
    }

    /// Whether registration answers the same for an address that has an
    /// account and one that doesn't, as the PHP package's
    /// `hidesRegisteredAddresses()`. New users then sign in once they've
    /// verified their address.
    pub fn hides_registered_addresses(&self) -> bool {
        self.features.registration && !self.registration.reveal_taken
    }
}

impl Default for KeyringConfig {
    fn default() -> Self {
        Self::from_env(&Env::default())
    }
}

#[cfg(feature = "testing")]
tokio::task_local! {
    static CONFIG_OVERRIDE: std::sync::Arc<KeyringConfig>;
}

/// The active [`KeyringConfig`], respecting a task-local test override when
/// one is in scope (used by the contract app's `X-Keyring-Test-Provider`
/// middleware so concurrent requests never race).
pub(crate) fn current() -> KeyringConfig {
    #[cfg(feature = "testing")]
    if let Ok(config) = CONFIG_OVERRIDE.try_with(|config| (**config).clone()) {
        return config;
    }

    laravel::config().section::<KeyringConfig>().clone()
}

/// Run `future` with `config` as the active [`KeyringConfig`] for this task.
#[cfg(feature = "testing")]
#[doc(hidden)]
pub async fn with_config_override<F: std::future::Future>(
    config: KeyringConfig,
    future: F,
) -> F::Output {
    CONFIG_OVERRIDE
        .scope(std::sync::Arc::new(config), Box::pin(future))
        .await
}

/// Carry an active task-local [`KeyringConfig`] override across a spawned
/// task when the `testing` feature is enabled.
pub(crate) async fn propagate<F: std::future::Future>(
    _config: KeyringConfig,
    future: F,
) -> F::Output {
    #[cfg(feature = "testing")]
    {
        CONFIG_OVERRIDE
            .scope(std::sync::Arc::new(_config), Box::pin(future))
            .await
    }
    #[cfg(not(feature = "testing"))]
    {
        future.await
    }
}
