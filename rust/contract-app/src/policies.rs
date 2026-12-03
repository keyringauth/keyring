//! What the policy tests (contract/tests/policies.test.ts) need, as the PHP
//! contract app has it: a policy closure that only users with certain names
//! notice, a pipeline step of the app's own, and routes of the app's own
//! behind the assurance middleware.

use laravel::http::{Json, Response};
use laravel::routing::Router;
use laravel_keyring::Requirement;
use laravel_keyring::events::Purpose;
use laravel_keyring::http::RequireAssurance;
use laravel_keyring::pipeline::{Context, Flow, Handling, Step};
use laravel_keyring::policy::{Attempt, Device};
use serde_json::json;

use crate::users::{User, Users};

/// The policy, by the user's name: someone whose name starts with
/// "Trusting" signs in with the password alone on a device they trust, and
/// someone whose name starts with "Wary" with the password alone unless the
/// `new_device` signal found something. Everyone else has the default.
pub fn policy(user: &User, attempt: &Attempt) -> Requirement {
    if user.name.starts_with("Trusting") && attempt.device().is_some_and(Device::is_trusted) {
        return Requirement::aal1();
    }

    if user.name.starts_with("Wary") {
        let new_device = attempt
            .risk
            .as_ref()
            .is_some_and(|risk| risk.has("new_device"));

        return if new_device {
            Requirement::aal2().if_enrolled()
        } else {
            Requirement::aal1()
        };
    }

    Requirement::aal2().if_enrolled()
}

/// Refuses to sign in anyone whose name starts with "Blocked", as a wrong
/// password is refused, after the device is noted.
#[derive(Debug)]
pub struct RefuseBlocked;

impl Step for RefuseBlocked {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            let blocked = context
                .user::<User>()
                .is_some_and(|user| user.name.starts_with("Blocked"));

            Ok(if context.attempt.purpose == Purpose::Login && blocked {
                Flow::Fail
            } else {
                Flow::Next
            })
        })
    }
}

/// Routes of the app's own, in the web group, behind the assurance
/// middleware: `keyring:aal2` and `keyring:aal2,device-bound`.
pub fn routes(route: &mut Router) {
    route
        .middleware(RequireAssurance::<Users>::aal2())
        .group(|route| {
            route.get("/contract/aal2", reached);
        });
    route
        .middleware(RequireAssurance::<Users>::aal2().device_bound())
        .group(|route| {
            route.get("/contract/aal2-device-bound", reached);
        });
}

async fn reached() -> Response {
    Response::new(Json(json!({ "reached": true })))
}
