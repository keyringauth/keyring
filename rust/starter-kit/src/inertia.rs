//! Inertia's middleware, Laravel's `HandleInertiaRequests`: the props every
//! page gets. The root view is `resources/views/app.html`, and the asset
//! version is a hash of Vite's build manifest, Laravel for Rust's defaults.

use laravel::http::Request;
use laravel::inertia::{self, Props, props};
use serde_json::Value;

use crate::users::User;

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

        Ok(props! {
            name => laravel::config().app.name.clone(),
            auth => serde_json::json!({ "user": user.as_ref().map(User::shared) }),
            status => status.clone(),
            statusMessage => message.map(str::to_owned),
            keyringResult => result.unwrap_or(Value::Null),
            keyringAlerts => alerts,
        })
    }
}
