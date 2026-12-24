//! The application's own pages: the home page, the dashboard and the
//! settings pages, appearance among them. Keyring registers everything
//! under `/login`, `/register`, `/confirm`, `/user/...` and the emailed
//! links itself.
//!
//! The settings pages show what's there and post to Keyring's routes:
//! `POST /user/email` for a new address, `PUT /user/password`, and
//! `/user/authenticators`, `/user/sessions` and `/user/devices` from
//! `@keyringjs/keyring`.

use laravel::auth::{Authenticate, Authenticated, RequireVerifiedEmail};
use laravel::db;
use laravel::http::{Middleware, Next, Redirect, Request, Response};
use laravel::inertia::{self, Page, props};
use laravel::validation::InvalidInput;
use laravel_keyring::Input;
use laravel_keyring::http::{RefuseWhileImpersonating, RequireFreshVerification};
use serde_json::{Value, json};

use crate::actions::text;
use crate::users::{User, Users, now};

pub fn web(route: &mut laravel::routing::Router) {
    route.get("/", welcome);

    // A signed-in user whose email address is verified. A guest goes to
    // the login page, which sends them back here once they've signed in,
    // and a user who hasn't verified their address to /email/verify. A
    // JSON request gets a 401 or 403 instead.
    route
        .middleware(Authenticate)
        .middleware(RequireVerifiedEmail)
        .group(|route| {
            route.get("/dashboard", dashboard);

            route.redirect("/settings", "/settings/profile");
            route.get("/settings/profile", profile);
            // Only the user changes their profile: an admin impersonating them
            // is refused, as on Keyring's own routes that change the account.
            route
                .patch("/settings/profile", update_profile)
                .middleware(RefuseWhileImpersonating);
            route.get("/settings/appearance", appearance);

            // Pages that change how the user signs in ask for a recent
            // verification as they load, so the requests they make to
            // Keyring's routes, which ask for one too, don't stop halfway.
            // The password's page is only there while users have passwords,
            // as Keyring's own password routes are.
            route.middleware(RequirePasswords).group(|route| {
                route
                    .middleware(RequireFreshVerification::<Users>::new())
                    .group(|route| {
                        route.get("/settings/password", password);
                    });
            });
            route
                .middleware(RequireFreshVerification::<Users>::new())
                .group(|route| {
                    route.get("/settings/security", security);
                    route.get("/settings/sessions", sessions);
                });
        });
}

/// Answers `404` once Keyring's password factor is off
/// (`PASSWORD_SIGN_IN=false`), and lets the request through otherwise.
struct RequirePasswords;

impl Middleware for RequirePasswords {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        if !laravel::config()
            .section::<laravel_keyring::KeyringConfig>()
            .factors
            .password
        {
            return Err(laravel::abort(404));
        }

        Ok(next.run(request).await)
    }
}

async fn welcome() -> Page {
    inertia::render("welcome", props! { canRegister => true })
}

async fn dashboard() -> Page {
    inertia::render("dashboard", props! {})
}

/// The name and the email address, with the change to a new address that's
/// waiting for confirmation, if there is one, as `GET /user/email` gives
/// it.
async fn profile(user: Authenticated<User>) -> laravel::Result<Page> {
    let pending = laravel_keyring::pending_email_change(&*user)
        .await?
        .map(|change| {
            json!({
                "email": change.value,
                "confirmed": change.confirmed_at.is_some(),
                "needsCurrentConfirmation": change.needs_current_confirmation,
                "expiresAt": iso8601(change.expires_at),
            })
        });

    Ok(inertia::render(
        "settings/profile",
        props! { pendingEmail => pending.unwrap_or(Value::Null) },
    ))
}

/// Saves the name. The email address changes through Keyring's
/// `POST /user/email`, which confirms the new address before it's used.
async fn update_profile(user: Authenticated<User>, request: Request) -> laravel::Result<Redirect> {
    let input: Input = request.parse().unwrap_or_default();
    let mut errors = InvalidInput::new();
    let name = text(&input, "name", &mut errors, 255);

    let Some(name) = name.filter(|_| errors.is_empty()) else {
        return Err(errors.into());
    };

    // Only the name: the address changes through Keyring's flow, and a
    // protected attribute named here would fail.
    laravel_keyring::protection::guard(&["name"])?;
    let (id, now) = (user.id, now());
    db::query!("UPDATE users SET name = {name}, updated_at = {now} WHERE id = {id}")
        .update()
        .await?;

    request.session()?.flash("status", "profile-updated");

    Ok(Redirect::back())
}

/// Light, dark or the system's: the page saves the choice in the browser
/// itself, and `HandleAppearance` reads it back for the root view.
async fn appearance() -> Page {
    inertia::render("settings/appearance", props! {})
}

async fn password(user: Authenticated<User>) -> laravel::Result<Page> {
    let has_password = user.password.is_some();
    let takes_current = has_password
        && laravel_keyring::UserKeyring::of(&*user)
            .await?
            .takes_current_password();

    Ok(inertia::render(
        "settings/password",
        props! {
            hasPassword => has_password,
            takesCurrentPassword => takes_current,
        },
    ))
}

/// The user's sign-in methods, what they can add, which of those take their
/// password, whether the account's sign-in methods are frozen, and the
/// configured identity providers when single sign-on can be linked.
async fn security(user: Authenticated<User>) -> laravel::Result<Page> {
    let methods = laravel_keyring::sign_in_methods(&*user).await?;
    let providers: Vec<Value> = if methods.enrollable.iter().any(|factor| factor == "sso") {
        laravel_keyring::sso::providers()
            .into_iter()
            .map(|provider| json!({ "name": provider.name, "label": provider.label }))
            .collect()
    } else {
        Vec::new()
    };

    Ok(inertia::render(
        "settings/security",
        props! {
            methods => serde_json::to_value(methods)?,
            providers => providers,
        },
    ))
}

/// The sessions and devices are loaded by the page itself, from
/// `GET /user/sessions` and `GET /user/devices`.
async fn sessions() -> Page {
    inertia::render("settings/sessions", props! {})
}

fn iso8601(seconds: i64) -> Option<String> {
    laravel::time::Timestamp::from_second(seconds)
        .ok()
        .map(|time| time.strftime("%Y-%m-%dT%H:%M:%S+00:00").to_string())
}
