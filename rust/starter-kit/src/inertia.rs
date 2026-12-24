//! Inertia's middleware, Laravel's `HandleInertiaRequests`: the props every
//! page gets. The root view is `resources/views/app.html`, and the asset
//! version is a hash of Vite's build manifest, Laravel for Rust's defaults.
//!
//! Beside it, `HandleAppearance` gives the root view the browser's choice of
//! light or dark, as the Laravel starter kit's middleware of the same name.

use laravel::http::{Middleware, Next, Request, Response};
use laravel::inertia::{self, Props, props};
use serde_json::Value;

use crate::users::User;

/// The cookies the browser writes itself, which `EncryptCookies` lets
/// through as they are: the appearance settings page's choice, and whether
/// the sidebar is open.
pub const PLAIN_COOKIES: [&str; 2] = ["appearance", "sidebar_state"];

pub struct HandleInertiaRequests;

impl inertia::Middleware for HandleInertiaRequests {
    async fn share(&self, request: &Request) -> laravel::Result<Props> {
        let user = request.user::<User>().await?;
        let session = request.session()?.clone();

        // Keyring flashes a status after a change ("authenticator-added",
        // "password-updated"...) and the data that came with it, such as
        // new recovery codes, encrypted, which `result()` reads.
        let status = session.get::<String>("status");
        let message = status.as_deref().map(|status| match status {
            // The app's own statuses, then Keyring's.
            "profile-updated" => "Your profile has been saved.",
            status => laravel_keyring::http::status_message(status).unwrap_or(status),
        });
        let result = laravel_keyring::http::result(&session, None);
        // The "was this you?" alerts a sign in flashes: entries in the
        // security log worth asking the user about, such as a wrong second
        // factor, each `{ type, factor, at, ip }`.
        let alerts = session
            .get::<Value>("keyring.alerts")
            .unwrap_or_else(|| Value::Array(Vec::new()));
        // Open unless the sidebar's own cookie says it was closed.
        let sidebar_open = request
            .cookie("sidebar_state")
            .is_none_or(|state| state == "true");

        Ok(props! {
            name => laravel::config().app.name.clone(),
            auth => serde_json::json!({ "user": user.as_ref().map(User::shared) }),
            sidebarOpen => sidebar_open,
            status => status.clone(),
            statusMessage => message.map(str::to_owned),
            keyringResult => result.unwrap_or(Value::Null),
            keyringAlerts => alerts,
            // Whether users have passwords (`PASSWORD_SIGN_IN`), for the
            // pages that offer to set or change one.
            passwords => laravel::config()
                .section::<laravel_keyring::KeyringConfig>()
                .factors
                .password,
        })
    }
}

/// Shares the `appearance` cookie the appearance settings page writes with
/// the root view: `light`, `dark` or `system`, the default. The root view
/// marks the page dark before it draws, so it doesn't flash light first.
pub struct HandleAppearance;

impl Middleware for HandleAppearance {
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let appearance = match request.cookie("appearance").as_deref() {
            Some("light") => "light",
            Some("dark") => "dark",
            _ => "system",
        };

        laravel::view::share("appearance", appearance);

        Ok(next.run(request).await)
    }
}
