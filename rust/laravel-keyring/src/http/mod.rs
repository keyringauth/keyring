//! Keyring's routes and their handlers, answering JSON as the contract in
//! `contract/` describes, or for a browser that doesn't ask for JSON, its
//! pages and redirects, and the middleware they run under.

mod assurance;
mod authenticators;
mod bearer;
mod challenge;
mod detours;
mod devices;
mod email;
mod email_sign_in;
mod enrolled;
mod forms;
mod fresh;
mod headers;
mod hold;
mod impersonation;
mod lock;
mod own_routes;
mod passkey;
mod passwords;
mod primary;
mod reasons;
mod register;
mod respond;
pub(crate) mod session;
mod sessions;
mod sign_in_link;
mod sso;
mod verification;

pub(crate) use lock::BETWEEN_ATTEMPTS;

use laravel::auth::{Auth, Authenticatable, Authenticated, UserProvider};
use laravel::container::Inject;
use laravel::http::middleware::LimitBody;
use laravel::http::{IntoResponse, Method, Redirect, Request, Response};
use laravel::notification::ReceivesMail;
use laravel::routing::Router;
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Value, json};

pub use self::assurance::RequireAssurance;
pub(crate) use self::bearer::carries as carries_bearer;
pub use self::bearer::{BearerCsrf, BearerSession, BearerTokens};
pub(crate) use self::detours::forget as forget_detours;
pub use self::enrolled::RequireEnrollment;
use self::fresh::ConfirmChange;
pub use self::fresh::{RequireFreshVerification, RequireOwner};
pub use self::headers::SecurityHeaders;
pub use self::hold::RequirePasswordChange;
pub(crate) use self::impersonation::IMPERSONATING;
pub use self::impersonation::RefuseWhileImpersonating;
pub(crate) use self::impersonation::refuse as refuse_while_impersonating;
pub(crate) use self::impersonation::step_up_to_start;
pub use self::lock::{BlockSession, EndUnsavedSignIns};
pub use self::own_routes::{ThrottleForms, ValidateSignature};
pub(crate) use self::passkey::sign_in_with_passkey;
pub(crate) use self::primary::sign_in_with_key;
pub use self::respond::{
    KeyringResponse, MissingPage, pull_intended, render, result, status_message, wants_json,
};
pub(crate) use self::respond::{previous_url, respond};
pub use self::session::AuthenticateSession;
pub(crate) use self::session::{reused, say};
pub(crate) use self::sessions::{
    contested, list as list_sessions, sign_out_everywhere, sign_out_others_here,
};
pub(crate) use self::sso::sign_in_with_identity;
use crate::config::KeyringConfig;
use crate::login::{self, Credentials, Factor, Outcome, Refusal, attempts};
use crate::sessions::EndReason;
use crate::timebox::Timebox;
use crate::user::IntegerId;

/// Keyring's own routes the PHP package names `login`, `login.store`,
/// `register`, `register.store` and `password.*`: the pages for a guest,
/// which the enrollment middleware doesn't let through, by their handlers'
/// paths under `laravel_keyring::http`.
const GUEST_HANDLERS: [&str; 8] = [
    "create",
    "store",
    "register::create",
    "register::store",
    "passwords::create",
    "passwords::store",
    "passwords::edit",
    "passwords::update",
];

/// Which of Keyring's routes the request matched, as its handler's path
/// under `laravel_keyring::http` (such as `sessions::index`), or `None` for
/// an application's own route, or none. Only a route Keyring registered,
/// for a feature that's on, has one of Keyring's handlers, as only a route
/// the PHP package registered has its name. Read from the matched route, so
/// it's there for middleware in the `web` group and on routes, not global
/// middleware.
pub(crate) fn keyrings_route(request: &Request) -> Option<&str> {
    let handler = request.current_route()?.handler();
    let path = handler.split('<').next().unwrap_or(handler);

    path.strip_prefix("laravel_keyring::http::")
}

/// Whether the request is one of Keyring's routes a user who still has to
/// enroll needs, as the PHP package's `RequireEnrollment::$except` names
/// them (`keyring.*`, `logout`, `verification.*` and
/// `user-password.update`): every one of Keyring's routes but a guest's.
pub(crate) fn needed_to_enroll(request: &Request) -> bool {
    keyrings_route(request).is_some_and(|handler| !GUEST_HANDLERS.contains(&handler))
}

/// Save where the request was going for a user sent to enroll, as the PHP
/// package's `Detours::remember()` with `Detours::ENROLLMENT`: see
/// [`step_up::enroll_first`](crate::step_up::enroll_first).
pub(crate) fn remember_detour<U>(
    session: &Session,
    request: &Request,
    user: &U,
    config: &KeyringConfig,
    url: Option<String>,
    requirement: Option<&crate::login::Requirement>,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    detours::remember(
        session,
        request,
        user,
        config,
        detours::ENROLLMENT,
        url,
        requirement,
    )
}

/// The routes that take the session lock, as the PHP package's routes call
/// `->block()` on them: they read and then write Keyring's session state, so
/// two requests with one session ID run one after the other. So does
/// signing out everywhere else, which keeps this session while it signs the
/// others out and gives it a new ID: of two sent with one session ID, a
/// stolen copy's and the owner's say, the second finds the session the
/// first replaced already gone.
pub(crate) const BLOCKING: &[(Method, &str)] = &[
    (Method::POST, "/login"),
    (Method::GET, "/login/passkey/options"),
    (Method::POST, "/login/passkey"),
    (Method::POST, "/login/email-code/send"),
    (Method::POST, "/login/email-code"),
    (Method::GET, "/login/{factor}/options"),
    (Method::POST, "/login/{factor}"),
    (Method::GET, "/login/challenge/{factor?}"),
    (Method::POST, "/login/challenge/{factor}"),
    (Method::POST, "/login/challenge/{factor}/send"),
    (Method::POST, headers::SIGN_IN_LINK),
    (Method::GET, "/confirm/{factor?}"),
    (Method::POST, "/confirm/{factor}"),
    (Method::POST, "/confirm/{factor}/send"),
    (Method::DELETE, "/user/sessions"),
    (Method::DELETE, "/user/devices"),
    (Method::POST, "/user/authenticators/{factor}"),
    (Method::POST, "/user/authenticators/{factor}/confirm"),
    (Method::POST, "/user/authenticators/{factor}/proof-options"),
    (Method::PATCH, "/user/authenticators/{factor}"),
    (Method::DELETE, "/user/authenticators/{factor}"),
    (Method::PUT, "/user/password"),
    (Method::DELETE, "/user/password"),
    (Method::POST, "/email-changes/{change}/confirm"),
    (Method::GET, "/auth/{provider}/redirect"),
    (Method::GET, "/auth/{provider}/callback"),
    (Method::GET, "/confirm/sso/redirect"),
    (Method::POST, "/impersonate/{user}"),
    (Method::POST, "/impersonate"),
    (Method::DELETE, "/impersonate"),
];

/// Register Keyring's routes for the users `P` finds, those of the
/// features `config` turns on, as the PHP package's `Keyring::routes()`.
/// [`KeyringServiceProvider`](crate::KeyringServiceProvider) calls it
/// itself unless [`KeyringConfig::routes`] is `false`; then the application
/// calls it where it wants them. Put them in the `web` group, which gives
/// them the session, cookies and CSRF check. A group around them can add
/// middleware of the application's own, as the PHP package's `middleware`
/// setting lists it:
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
/// # #[derive(Clone, Copy)] struct Audit;
/// # impl laravel::http::Middleware for Audit {
/// #     async fn handle(&self, request: laravel::http::Request, next: laravel::http::Next) -> laravel::Result<laravel::http::Response> {
/// #         Ok(next.run(request).await)
/// #     }
/// # }
/// use laravel_keyring::KeyringConfig;
///
/// laravel::Application::configure()
///     .with_config(|config, _| {
///         config.section_mut::<KeyringConfig>().routes = false;
///     })
///     .with_routing(|routing, config| {
///         let keyring = config.section::<KeyringConfig>().clone();
///
///         routing.web(move |route| {
///             route.middleware(Audit).group(|route| {
///                 laravel_keyring::http::routes::<Users>(route, &keyring);
///             });
///         });
///     });
/// ```
///
/// Each answer carries [`SecurityHeaders`] whatever group it's in.
///
/// They're registered under [`KeyringConfig::prefix`] and on
/// [`KeyringConfig::domain`] here, where the PHP package's
/// `Keyring::routes()` leaves those to the group around it: Keyring makes
/// the URLs of its own pages from those two settings, so set them rather
/// than putting the routes in a group with a prefix or domain of its own.
pub fn routes<P>(route: &mut Router, config: &KeyringConfig)
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let features = config.features.clone();
    let sso = crate::sso::enabled(config);
    // The posted callback and the notifications are only for the providers
    // configured, by name, so an application's own `POST /auth/{name}/...`
    // for a name Keyring doesn't configure isn't shadowed by Keyring's.
    let posting: Vec<String> = config
        .sso
        .providers
        .iter()
        .map(|provider| provider.name.clone())
        .filter(|name| crate::sso::driver::check_name(name).is_ok())
        .collect();
    let sign_in_links = crate::config::EmailCodes::sends_links(config);
    let email_sign_in = crate::config::EmailCodes::signs_in(config);
    // Without the password factor nothing saves a password: a reset would
    // set one nobody can sign in with, and unlink every identity provider.
    let passwords = config.registers(&Factor::Password);
    // Under `prefix` and on `domain`, which every URL Keyring makes for
    // one of these follows.
    let group = route.prefix(&crate::urls::path_in(&config.prefix, "/"));
    let group = match crate::urls::host(config) {
        Some(host) => group.domain(&host),
        None => group,
    };

    // The routes that take a passkey's answer, which is a few kilobytes,
    // read no more than that: one near Laravel for Rust's 2 MB limit costs many
    // times its size to decode.
    let answers = LimitBody::bytes(login::passkeys::MOST_ANSWER_BYTES);

    group.middleware(SecurityHeaders).group(|route| {
        if features.registration {
            route.get("/register", register::create::<P::User>);
            route.post("/register", register::store::<P>);
        }
        if features.reset_passwords && passwords {
            route.get("/forgot-password", passwords::create::<P::User>);
            route.post("/forgot-password", passwords::store::<P>);
            route.get(headers::RESET_PAGE, passwords::edit::<P::User>);
            route.post(headers::RESET_FORM, passwords::update::<P>);
        }

        route.get("/login", create::<P::User>);
        route.post("/login", store::<P>);
        // The PHP package's `/login/{factor}` routes, which take any primary
        // factor but `challenge`: passkeys have their own, and the rest,
        // the application's own first factors among them, these two, which
        // answer `404` for anything else.
        route.get("/login/passkey/options", passkey::options::<P::User>);
        route
            .post("/login/passkey", passkey::store::<P>)
            .middleware(answers);
        // Signing in with an emailed code, before `/login/{factor}`, while
        // the codes sign in (`EmailCodes::as_sign_in()`).
        if email_sign_in {
            route.post("/login/email-code/send", email_sign_in::send::<P>);
            route.post("/login/email-code", email_sign_in::store::<P>);
        }
        route.get("/login/{factor}/options", primary::options::<P::User>);
        route
            .post("/login/{factor}", primary::store::<P>)
            .middleware(answers);
        route.get("/login/challenge/{factor?}", challenge::show::<P>);
        route
            .post("/login/challenge/{factor}", challenge::verify::<P>)
            .middleware(answers);
        route.post("/login/challenge/{factor}/send", challenge::send::<P>);
        // The button on the page a sign-in link opens: the code, verified
        // as typing it would be. Only while the emails carry the link, as
        // the PHP package's `RequireSignInLinks` answers `404` until then.
        if sign_in_links {
            route.post(headers::SIGN_IN_LINK, challenge::link_verify::<P>);
        }
        // The same challenge machinery, for a signed-in user confirming it's
        // them. A browser impersonating someone can't prove anything as
        // them.
        route.middleware(RefuseWhileImpersonating).group(|route| {
            route.get("/confirm/{factor?}", challenge::confirm_show::<P>);
            route
                .post("/confirm/{factor}", challenge::confirm_verify::<P>)
                .middleware(answers);
            route.post("/confirm/{factor}/send", challenge::confirm_send::<P>);
        });
        route.post("/logout", destroy::<P::User>);
        route.get("/user/sessions", sessions::index::<P::User>);

        if features.devices {
            route.get("/user/devices", devices::index::<P::User>);
        }

        // Changing how someone signs in needs a recent verification,
        // as long as `changes_fresh_for` asks for one, and is refused to a
        // browser impersonating them, whatever `changes_fresh_for` says.
        route
            .middleware(RefuseWhileImpersonating)
            .middleware(RequireFreshVerification::<P>::for_changes())
            .group(|route| {
                // Adding, renaming and removing authenticators, the PHP
                // package's `keyring.authenticators.*` routes, with
                // `Features::manageAuthenticators()`. Renaming and removing
                // name the authenticator where enrolling names the factor:
                // Laravel for Rust's router takes one parameter name there, so
                // both are `{factor}`.
                if features.manage_authenticators {
                    route.post("/user/authenticators/{factor}", authenticators::store::<P>);
                    route
                        .post(
                            "/user/authenticators/{factor}/confirm",
                            authenticators::confirm::<P>,
                        )
                        .middleware(answers);
                    route.post(
                        "/user/authenticators/{factor}/proof-options",
                        authenticators::proof_options::<P>,
                    );
                    route.patch("/user/authenticators/{factor}", authenticators::update::<P>);
                }

                // Asking to change the address, the PHP package's
                // `keyring.email.store`, with `Features::emailChanges()`.
                if features.email_changes {
                    route.post("/user/email", email::store::<P>);
                }
            });

        // What only ends something takes the owner's verification
        // (`ConfirmChange::ending`), so an owner can act whatever somebody
        // else may have added.
        route
            .middleware(RefuseWhileImpersonating)
            .middleware(ConfirmChange::<P>::ending())
            .group(|route| {
                route.delete("/user/sessions", sessions::destroy_others::<P>);

                if features.devices {
                    route.delete("/user/devices", devices::destroy_others::<P>);
                    route.delete("/user/devices/{device}", devices::destroy::<P>);
                }

                if features.email_changes {
                    route.delete("/user/email", email::destroy::<P::User>);
                }
            });

        // Routes where the check depends on whether the target is something
        // the account counts on or something new.
        route.middleware(RefuseWhileImpersonating).group(|route| {
            if features.manage_authenticators {
                route
                    .delete(
                        "/user/authenticators/{factor}",
                        authenticators::destroy::<P>,
                    )
                    .middleware(ConfirmChange::<P>::authenticator());
            }

            if features.update_passwords && passwords {
                route
                    .middleware(ConfirmChange::<P>::password())
                    .group(|route| {
                        route.put("/user/password", passwords::change::<P>);
                        route.delete("/user/password", passwords::destroy::<P>);
                    });
            }
        });

        if features.email_changes {
            route.get("/user/email", email::show::<P::User>);

            // The emailed links, for whoever opens them. The `GET` only
            // shows a page with a button; the button's `POST` acts.
            route.get(headers::EMAIL_CONFIRM_PAGE, email::link_page::<P::User>);
            route.post(headers::EMAIL_CONFIRM_FORM, email::confirm::<P>);
            route.get(headers::EMAIL_REVERT_PAGE, email::link_page::<P::User>);
            route.post(headers::EMAIL_REVERT_FORM, email::revert::<P>);
        }

        // Signing in with an identity provider, confirming a step-up with
        // one, and the callback it sends the user back to, once single
        // sign-on is on and a provider is configured, as the PHP package
        // registers them. Each answers `404` for a provider that isn't.
        // Linking is `POST /user/authenticators/sso`, with the other sign-in
        // methods.
        if sso {
            route.get("/auth/{provider}/redirect", sso::redirect::<P>);
            route.get("/auth/{provider}/callback", sso::callback::<P>);
            // Where a provider that posts back (Apple, with
            // `response_mode=form_post`) sends the user. The POST comes
            // from the provider's site, without the session cookie, so the
            // session isn't started, nor locked: a new session's cookie
            // would replace the browser's. Nor is the CSRF token asked for,
            // which only a page of the application's own could send. The
            // cookie the sign in was started with ties the POST to the
            // browser instead (`sso::bindings`).
            //
            // Where a provider sends its server-to-server notifications
            // (Apple's, when a user stops using it with the application,
            // deletes their account or turns their relay address off or
            // on), from its servers: without the session or the CSRF token
            // too, and each is a JWT the provider signed.
            for name in &posting {
                // The callback's own path for the name, which the router
                // would otherwise only find a POST at.
                route.get(&format!("/auth/{name}/callback"), sso::callback::<P>);

                for (path, handler) in [
                    (format!("/auth/{name}/callback"), true),
                    (format!("/auth/{name}/notifications"), false),
                ] {
                    let registered = if handler {
                        route.post(&path, sso::hold::<P>)
                    } else {
                        route.post(&path, sso::notify::<P>)
                    };

                    registered
                        .without_middleware::<laravel::session::StartSession>()
                        .without_middleware::<BlockSession>()
                        .without_middleware::<EndUnsavedSignIns>()
                        .without_middleware::<laravel::http::middleware::PreventRequestForgery>()
                        .without_middleware::<AuthenticateSession<P>>()
                        .without_middleware::<RequirePasswordChange<P>>()
                        .without_middleware::<RequireEnrollment<P>>();
                }
            }
            route
                .get(sso::CONFIRM_REDIRECT, sso::reauthenticate::<P>)
                .middleware(RefuseWhileImpersonating);
        }
        // Only something shaped like a handle gets as far as being looked
        // for, or asked to confirm: the PHP package's route constraint.
        route
            .middleware(sessions::OnlyHandles)
            .middleware(RefuseWhileImpersonating)
            .middleware(ConfirmChange::<P>::ending())
            .group(|route| {
                route.delete("/user/sessions/{session}", sessions::destroy::<P::User>);
            });

        // The "this wasn't me" link a new-device email carries, opened signed
        // in or not. Its page changes nothing; its button acts.
        if features.devices {
            route.get(headers::DEVICE_REPORT, devices::page_for_link::<P::User>);
            route.post(headers::DEVICE_REPORT, devices::report::<P>);
        }

        // The link in an emailed code's email, when it sends one, for
        // anyone who opens it, signed in or not. Its page changes nothing;
        // its button posts the code to the route above.
        if sign_in_links {
            route.get(headers::SIGN_IN_LINK, sign_in_link::page_for_link::<P>);
        }

        // The verification link is often opened signed out, so its page
        // checks for a user itself.
        if features.email_verification {
            route.get("/email/verify", verification::notice::<P::User>);
            route.get(headers::VERIFY_LINK, verification::page_for_link::<P::User>);
            // Following it, and sending another, are the user's to do, so
            // both are refused while impersonating.
            route.middleware(RefuseWhileImpersonating).group(|route| {
                route.post(headers::VERIFY_LINK, verification::verify::<P::User>);
                route.post(
                    "/email/verification-notification",
                    verification::send::<P::User>,
                );
            });
        }

        // Signing in as another user takes what `impersonation` asks, by
        // default two factors proved in the last 15 minutes, and isn't
        // offered to a browser that's impersonating already. Stopping is
        // for anyone who is.
        if features.impersonation {
            route
                .middleware(RefuseWhileImpersonating)
                .middleware(impersonation::ImpersonationGate::<P>::new())
                .group(|route| {
                    route.post("/impersonate/{user}", impersonation::store::<P>);
                });
            route.post("/impersonate", impersonation::destroy::<P>);
            route.delete("/impersonate", impersonation::destroy::<P>);
        }
    });
}

/// Mark Keyring's email verification link as the application's
/// `verify_email` page, which Laravel for Rust asks of a session guard whose
/// user type derives `MustVerifyEmail`. A service provider can't, so the
/// application calls it in `with_auth`, beside the guard:
///
/// ```no_run
/// # #[derive(Clone, laravel::auth::MustVerifyEmail)]
/// # struct User { id: i64, email: String, email_verified_at: Option<laravel::time::Timestamp> }
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { self.id }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # fn configure(builder: laravel::foundation::ApplicationBuilder) -> laravel::foundation::ApplicationBuilder {
/// builder.with_auth(|auth, _| {
///     laravel_keyring::http::verification_page::<User>(auth);
/// })
/// # }
/// ```
///
/// Its route, `/email/verify/{id}/{hash}`, is there while
/// `features.email_verification` is on. Call [`auth_pages`] instead to also
/// mark Keyring's login and verification notice pages for Laravel for Rust's
/// `Authenticate` and `RequireVerifiedEmail` middleware.
pub fn verification_page<U>(auth: &mut laravel::auth::AuthConfig)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    auth.__page(
        laravel::auth::__PageKind::VerifyEmail,
        verification::page_for_link::<U>,
        concat!(file!(), ":", line!()),
    );
}

/// Mark Keyring's pages for Laravel for Rust's authentication middleware:
/// `/login` for `Authenticate`, and, while `features.email_verification` is
/// on, `/email/verify` for `RequireVerifiedEmail` and
/// `/email/verify/{id}/{hash}` for `MustVerifyEmail`. A service provider
/// can't mark pages, so the application calls this in `with_auth`, beside
/// the session guard:
///
/// ```no_run
/// # #[derive(Clone, laravel::auth::MustVerifyEmail)]
/// # struct User { id: i64, email: String, email_verified_at: Option<laravel::time::Timestamp> }
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { self.id }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # fn configure(builder: laravel::foundation::ApplicationBuilder) -> laravel::foundation::ApplicationBuilder {
/// use laravel_keyring::KeyringConfig;
///
/// builder.with_auth(|auth, config| {
///     laravel_keyring::http::auth_pages::<User>(auth, config.section::<KeyringConfig>());
/// })
/// # }
/// ```
pub fn auth_pages<U>(auth: &mut laravel::auth::AuthConfig, config: &KeyringConfig)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    auth.__page(
        laravel::auth::__PageKind::Login,
        create::<U>,
        concat!(file!(), ":", line!()),
    );

    if config.features.email_verification {
        auth.__page(
            laravel::auth::__PageKind::VerificationNotice,
            verification::notice::<U>,
            concat!(file!(), ":", line!()),
        );
        verification_page::<U>(auth);
    }
}

pub(crate) fn config() -> KeyringConfig {
    crate::config::current()
}

/// One of Keyring's pages, as [`respond::render`] renders it.
fn page(request: &Request, name: &str, props: Value) -> laravel::Result<Response> {
    respond::render(request, name, props)
}

/// A status, as the PHP package's `StatusResponse` answers it: JSON with
/// its message, and where to go next when it isn't back, with the name of
/// Keyring's page that is, such as `login`, or for a browser that doesn't
/// ask for JSON, a redirect there, or back, with the status flashed.
fn status(request: &Request, status: &str, redirect: Option<String>) -> laravel::Result<Response> {
    respond(
        request,
        &KeyringResponse::status_with(status, serde_json::Map::new(), redirect),
    )
}

/// A status with data of its own, which a browser's page reads with
/// [`result`].
fn answer_status(
    request: &Request,
    status: &str,
    redirect: Option<String>,
    data: serde_json::Map<String, Value>,
) -> laravel::Result<Response> {
    respond(
        request,
        &KeyringResponse::status_with(status, data, redirect),
    )
}

/// The flashed status as a message for a page to show, as the PHP
/// package's `statusMessage()`: one of Keyring's slugs as its message, and
/// any other text as it is.
fn status_message_of(session: &Session) -> Option<String> {
    let status = session.get::<String>("status")?;

    Some(status_message(&status).map_or(status, str::to_owned))
}

/// A required text field, Laravel's `required` and `string` rules, with
/// their messages on the field when it isn't one.
fn required_string(
    input: &serde_json::Map<String, Value>,
    field: &str,
    errors: &mut InvalidInput,
) -> Option<String> {
    let label = field.replace('_', " ");

    match input.get(field) {
        None | Some(Value::Null) => {
            errors.add(field, format!("The {label} field is required."));
            None
        }
        Some(Value::String(value)) if value.trim().is_empty() => {
            errors.add(field, format!("The {label} field is required."));
            None
        }
        Some(Value::String(value)) => Some(value.clone()),
        Some(_) => {
            errors.add(field, format!("The {label} field must be a string."));
            None
        }
    }
}

/// An address field: `required`, `string`, `email` and `max:255`.
fn email_field(
    input: &serde_json::Map<String, Value>,
    field: &str,
    errors: &mut InvalidInput,
) -> Option<String> {
    let value = required_string(input, field, errors)?;
    let label = field.replace('_', " ");

    if !looks_like_an_address(&value) {
        errors.add(
            field,
            format!("The {label} field must be a valid email address."),
        );
        return None;
    }

    if value.chars().count() > 255 {
        errors.add(
            field,
            format!("The {label} field must not be greater than 255 characters."),
        );
        return None;
    }

    Some(value)
}

/// Laravel's `email` rule, roughly: something before an `@`, a domain after
/// it, and no spaces.
fn looks_like_an_address(value: &str) -> bool {
    match value.rsplit_once('@') {
        Some((local, domain)) => {
            !local.is_empty()
                && !domain.is_empty()
                && !domain.starts_with('.')
                && !domain.ends_with('.')
                && !value.chars().any(char::is_whitespace)
        }
        None => false,
    }
}

/// Where a signed-in browser is sent from a guest route: `home`, as an
/// absolute URL.
pub(crate) fn home(config: &KeyringConfig) -> Redirect {
    Redirect::to(laravel::url::to(&config.home))
}

/// A signed-in browser sent on from a guest page to `home`, the status
/// flashed for the page kept for `home` to show, such as `device-reported`
/// pressed in a browser that's still signed in.
fn home_keeping_status(config: &KeyringConfig, session: &Session) -> Response {
    if session.has("status") {
        session.keep(["status"]);
    }

    home(config).into_response()
}

/// Sign the browser out here when what the request did ended the session
/// it's on, such as a "this wasn't me" link pressed on the device it signs
/// out: the status that follows then goes on the session the browser is
/// left with, rather than the next request finding the session ended and
/// answering `signed-out` on a new one.
///
/// Not while impersonating: the session middleware ends an impersonation
/// whose record ended and sends the impersonator back, with
/// `ImpersonationEnded`, where signing out here would empty the session
/// with the impersonator's parked one in it.
async fn sign_out_if_ended<U: Authenticatable>(
    auth: &Auth<U>,
    session: &Session,
    reason: EndReason,
) -> laravel::Result<()> {
    if crate::impersonation::active(session) {
        return Ok(());
    }

    let Some(id) = session.get::<String>(crate::sessions::KEY) else {
        return Ok(());
    };

    let ended = crate::sessions::find(&id)
        .await?
        .is_none_or(|record| record.revoked_at.is_some());

    if ended && auth.check().await? {
        login::sign_out_current_device(auth, session, reason).await?;
    }

    Ok(())
}

/// `GET /login`.
async fn create<U: Authenticatable>(
    auth: Auth<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response> {
    let config = config();

    if auth.check().await? {
        return Ok(home_keeping_status(&config, &session));
    }

    // The identity providers to offer buttons for, once single sign-on is
    // on.
    let mut props = json!({
        "canResetPassword": config.features.reset_passwords
            && config.registers(&Factor::Password),
        "canRegister": config.features.registration,
        "canSignInWithPassword": config.registers(&Factor::Password),
        "emailSignIn": email_sign_in::props(&session, &config),
        "status": status_message_of(&session),
        "providers": crate::sso::buttons(&config),
    });
    // How this browser last signed in, only with the feature on.
    if config.features.last_login_method {
        props["lastLoginMethod"] = json!(crate::last_login_method::of(&request));
    }

    page(&request, "login", props)
}

/// `POST /login`: a password sign in.
async fn store<P>(
    auth: Auth<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    if auth.check().await? {
        return Ok(home(&config()).into_response());
    }

    sign_in_with_password(&auth, &*users, &session, &request).await
}

/// A password sign in from the username and password the request sent:
/// `POST /login`, and [`crate::sign_in::attempt()`] for a route of the
/// application's own. Signed in, on to the challenge, or the refusal as an
/// error, as the PHP package's pipeline answers.
pub(crate) async fn sign_in_with_password<P>(
    auth: &Auth<P::User>,
    users: &P,
    session: &Session,
    request: &Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();

    // Only while the application has the password, as the PHP package's
    // `attempt()` answers `404` for a factor it doesn't have.
    if !config.registers(&Factor::Password) {
        return Err(laravel::abort(404));
    }

    // Another way of signing in started: an email sign-in this browser was
    // waiting on is over, as the PHP package's `attempt()` forgets it.
    login::email_sign_in::forget(session);

    // A password a test passes needs nothing posted, as its rules are
    // skipped (see `testing::fake`).
    let faked = crate::faked::decision(login::Factor::Password.key()).await == Some(true);
    let (username, password, ticked) = credentials_from(request, &config, faked)?;
    let timebox = Timebox::start(config.timebox);
    let mut credentials = Credentials::new(&username, &password);
    credentials.remember = ticked.remember;
    let device = crate::devices::token(request, &config);

    let outcome = match login::attempt(
        auth,
        users,
        &config,
        &credentials,
        request,
        config.client_ip(request),
        device.as_deref(),
        session,
    )
    .await
    {
        Ok(outcome) => outcome,
        // A failure takes as long as a refusal, as the passkey's does, so
        // how long it took says nothing about how far it got.
        Err(error) => {
            timebox.wait().await;

            return Err(error);
        }
    };

    match outcome {
        Outcome::Authenticated { user, proved } => {
            // A sign in that was half done in this browser is over.
            attempts::forget(session);
            let alerts =
                login::complete(auth, session, request, &config, &user, &proved, ticked).await?;

            authenticated(request, &config, Some(alerts), false)
        }
        // The policy asks for more: a pending login, which the challenge
        // page carries on. It replaces one already in this browser.
        Outcome::Challenge {
            user,
            proved,
            passed,
        } => {
            challenge::begin(session, &config, &user, proved, ticked, &passed)?;

            challenge::challenged(request, login::Purpose::Login)
        }
        Outcome::Refused(refusal) => {
            timebox.wait().await;

            Err(refused(&config.username, &refusal))
        }
    }
}

/// The username and password from the form, or a 422 that names each one
/// that's missing, and whether "remember me" and "don't ask again on this
/// device" were ticked. A password a test passes may be missing.
fn credentials_from(
    request: &Request,
    config: &KeyringConfig,
    faked: bool,
) -> laravel::Result<(String, String, login::Ticked)> {
    let input: serde_json::Map<String, Value> = request.parse()?;
    let field = |name: &str| {
        input
            .get(name)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_owned)
    };

    let username = field(&config.username);
    let password = field("password").or_else(|| faked.then(String::new));
    let mut errors = InvalidInput::new();

    if username.is_none() {
        errors.add(
            &config.username,
            format!("The {} field is required.", config.username),
        );
    }
    if password.is_none() {
        errors.add("password", "The password field is required.");
    }

    match (username, password) {
        (Some(username), Some(password)) => {
            Ok((username, password, login::Ticked::from_input(&input)))
        }
        _ => Err(errors.into()),
    }
}

pub(crate) use self::reasons::render as render_reasons;
pub use self::reasons::{RefusalReason, refusal_reason};

/// A refusal as its answer: the message on the field, with the refusal's
/// status and reason.
pub(crate) fn refused(field: &str, refusal: &Refusal) -> laravel::Error {
    let errors = InvalidInput::new().with(field, refusal.message());

    refusal_because(refusal.reason(), refusal.status(), errors)
}

/// A refusal Keyring decided, as [`invalid`] answers it, whose JSON also
/// says why (`reason`).
pub(crate) fn refusal_because(
    reason: RefusalReason,
    status: u16,
    errors: InvalidInput,
) -> laravel::Error {
    reasons::note(reason, &errors.to_string());

    invalid(status, errors)
}

/// A refusal with its errors on fields and a status of its own, such as a
/// `429` for a lockout: as JSON, with that status, and for a browser that
/// doesn't ask for JSON, a redirect back with the errors and the input, as
/// Laravel's `ValidationException` answers whatever its status.
/// Laravel for Rust only redirects a `422` back, so a browser's is given that
/// status, which the redirect doesn't show.
pub(crate) fn invalid(status: u16, errors: InvalidInput) -> laravel::Error {
    let browser = laravel::context::Context::current().is_some()
        && laravel::context::get_hidden::<bool>(BROWSER) == Some(true);

    laravel::Error::new(if browser { 422 } else { status }, errors)
}

/// The hidden context value [`SecurityHeaders`] sets on Keyring's routes
/// for a request that doesn't want JSON, which [`invalid`] reads.
pub(crate) const BROWSER: &str = "keyring.browser";

/// Signed in, as the PHP package's `AuthenticatedResponse`: on to the page
/// the browser was going to before it was sent to sign in, or `home`, with
/// the sign in's "was this you?" alerts. `registered` for a new account's,
/// the PHP package's `RegisterResponse`.
pub(crate) fn authenticated(
    request: &Request,
    config: &KeyringConfig,
    alerts: Option<Vec<Value>>,
    registered: bool,
) -> laravel::Result<Response> {
    let home = laravel::url::to(&config.home);

    respond(
        request,
        &if registered {
            KeyringResponse::Registered { home, alerts }
        } else {
            KeyringResponse::Authenticated { home, alerts }
        },
    )
}

/// `POST /logout`: end the session's record and sign the browser out, which
/// moves it to a new session for the guest that's left.
async fn destroy<U>(
    user: Authenticated<U>,
    auth: Auth<U>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    if crate::impersonation::active(&session) {
        // The impersonator's parked session ends with this one, and only
        // this browser is signed out: the user's "remember me" token is
        // left alone, as the cookies are the impersonator's.
        let ended = crate::impersonation::signed_out::<U>(&session, &request).await;
        let signed_out = crate::impersonation::sign_out_browser(
            &auth,
            &session,
            EndReason::LoggedOut,
            login::unix_now(),
        )
        .await;

        ended?;
        signed_out?;
    } else {
        login::sign_out(&auth, &session, EndReason::LoggedOut).await?;
    }

    crate::events::dispatch(crate::events::LoggedOut { user: user.0 }).await?;

    signed_out_of_this_browser(&request)
}

/// The answer to signing this browser out, as the PHP package's
/// `LogoutResponse`: a `204` for JSON and the site's root for a browser,
/// and as on any sign out, nothing the session cached stays in the browser.
fn signed_out_of_this_browser(request: &Request) -> laravel::Result<Response> {
    respond(request, &KeyringResponse::Logout)
}

/// A rate limiter on Keyring's routes refused: Laravel's `429`, whose JSON
/// also says why (`reason` `throttled`).
fn throttled(refused: laravel::rate_limit::TooManyAttempts) -> laravel::Error {
    reasons::note(RefusalReason::Throttled, &refused.to_string());

    refused.into()
}

/// The seconds a refused request is told to wait, as its `Retry-After`
/// header says: whole seconds, rounded up, at least one.
fn retry_after(refused: &laravel::rate_limit::TooManyAttempts) -> u64 {
    let wait: std::time::Duration = *refused.retry_after();

    u64::try_from(wait.as_millis().div_ceil(1_000))
        .unwrap_or(u64::MAX)
        .max(1)
}

/// A time from the table as ISO 8601, as the PHP package answers them.
pub(crate) fn iso8601(seconds: i64) -> Option<String> {
    laravel::time::Timestamp::from_second(seconds)
        .ok()
        .map(|time| time.strftime("%Y-%m-%dT%H:%M:%S+00:00").to_string())
}

/// The answer to a request whose session has just been signed out, as the
/// PHP package's `SignedOutResponse` gives it: a `401` naming the login page
/// for JSON, otherwise back to log in with the `signed-out` status, and
/// back where the browser was once it has.
fn signed_out(request: &Request, reason: &str) -> laravel::Result<Response> {
    respond(
        request,
        &KeyringResponse::SignedOut {
            reason: reason.to_owned(),
        },
    )
}

/// The answer to a request the session middleware has just signed out, as
/// the PHP package's `AuthenticateSession::signedOut()`: a page that also
/// serves guests (`sessions.continue_as_guest`) is asked for again, now as
/// a guest, rather than sent to log in. A redirect and not the rest of this
/// request, which would run on the session that just ended, ahead of the
/// application's own answer, which would send it to log in.
///
/// Inertia loads it in full: a redirect is followed with the same headers,
/// so a partial reload would come back with only the props it asked for.
/// For every reason, so the login page never goes to whichever browser
/// asked next. The `signed-out` status is flashed on the new session, so a
/// page that shows statuses can say why. No intended URL is saved.
fn session_ended(request: &Request, reason: &str) -> laravel::Result<Response> {
    if !continues_as_guest(request, &config().sessions.continue_as_guest) {
        return signed_out(request, reason);
    }

    let url = request.full_url();
    let response = if request.header("x-inertia").is_some() {
        respond::load_in_full(&url)
    } else {
        Redirect::to(url).into_response()
    };

    // As on sign out: nothing the session cached stays in the browser.
    Ok(respond::clear_site_data_on_sign_out(
        request,
        response.with("status", "signed-out"),
    ))
}

/// Whether a signed-out page visit carries on as a guest: a `GET` that
/// doesn't ask for JSON, to a path `routes` lists. A list with an empty
/// entry in it lists nothing, as the PHP package ignores a list with
/// anything but route names in it.
fn continues_as_guest(request: &Request, routes: &[String]) -> bool {
    if routes.is_empty() || routes.iter().any(String::is_empty) {
        return false;
    }

    let path = request.path();

    request.method() == Method::GET
        && !wants_json(request)
        && routes.iter().any(|route| match route.strip_suffix('*') {
            Some(prefix) => path.starts_with(prefix),
            None => path == route,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visit(method: Method, path: &str, accept: &str) -> Request {
        Request::from_http(
            laravel::axum::http::Request::builder()
                .method(method)
                .uri(path)
                .header("accept", accept)
                .body(laravel::axum::body::Body::empty())
                .unwrap(),
        )
    }

    #[test]
    fn only_a_page_visit_to_a_listed_path_continues_as_a_guest() {
        let routes = vec!["/welcome".to_owned(), "/docs/*".to_owned()];
        let html = "text/html";

        assert!(continues_as_guest(
            &visit(Method::GET, "/welcome", html),
            &routes
        ));
        assert!(continues_as_guest(
            &visit(Method::GET, "/welcome?a=1", html),
            &routes
        ));
        assert!(continues_as_guest(
            &visit(Method::GET, "/docs/install", html),
            &routes
        ));
        assert!(!continues_as_guest(
            &visit(Method::GET, "/welcomes", html),
            &routes
        ));
        assert!(!continues_as_guest(
            &visit(Method::POST, "/welcome", html),
            &routes
        ));
        assert!(!continues_as_guest(
            &visit(Method::HEAD, "/welcome", html),
            &routes
        ));
        assert!(!continues_as_guest(
            &visit(Method::GET, "/welcome", "application/json"),
            &routes
        ));
        assert!(!continues_as_guest(
            &visit(Method::GET, "/welcome", html),
            &[]
        ));
        assert!(!continues_as_guest(
            &visit(Method::GET, "/welcome", html),
            &["/welcome".to_owned(), String::new()]
        ));
    }

    #[test]
    fn times_are_iso_8601_in_utc() {
        assert_eq!(iso8601(0).as_deref(), Some("1970-01-01T00:00:00+00:00"));
    }

    #[test]
    fn refusals_put_their_message_on_the_username_field() {
        let error = refused(&KeyringConfig::default().username, &Refusal::Credentials);
        let errors = error.downcast_ref::<InvalidInput>().unwrap();

        assert_eq!(
            errors.errors()["email"],
            ["These credentials do not match our records."]
        );
    }

    #[test]
    fn only_the_routes_that_read_and_then_write_the_session_take_its_lock() {
        let uris: Vec<&str> = BLOCKING.iter().map(|(_, uri)| *uri).collect();

        assert_eq!(
            uris,
            [
                "/login",
                "/login/passkey/options",
                "/login/passkey",
                "/login/email-code/send",
                "/login/email-code",
                "/login/{factor}/options",
                "/login/{factor}",
                "/login/challenge/{factor?}",
                "/login/challenge/{factor}",
                "/login/challenge/{factor}/send",
                "/login/challenge/email-code/link",
                "/confirm/{factor?}",
                "/confirm/{factor}",
                "/confirm/{factor}/send",
                "/user/sessions",
                "/user/devices",
                "/user/authenticators/{factor}",
                "/user/authenticators/{factor}/confirm",
                "/user/authenticators/{factor}/proof-options",
                "/user/authenticators/{factor}",
                "/user/authenticators/{factor}",
                "/user/password",
                "/user/password",
                "/email-changes/{change}/confirm",
                "/auth/{provider}/redirect",
                "/auth/{provider}/callback",
                "/confirm/sso/redirect",
                "/impersonate/{user}",
                "/impersonate",
                "/impersonate",
            ]
        );
        assert!(!uris.contains(&"/logout"));
        // Ending one session doesn't, as in the PHP package.
        assert!(!uris.contains(&"/user/sessions/{session}"));
    }
}
