//! The contract app's own pages, in the web group, as contract/README.md
//! specifies them: `GET /welcome` and `GET /docs/{page}`, pages that also
//! serve guests, listed in
//! `sessions.continue_as_guest`.

use laravel::auth::Auth;
use laravel::http::{Json, Response};
use laravel::routing::Router;
use laravel::session::Session;
use serde_json::json;

use crate::users::User;

pub fn routes(route: &mut Router) {
    route.get("/welcome", welcome);
    route.get("/docs/{page}", welcome);
}

/// `GET /welcome`: who is signed in, if anyone, and the status flashed to
/// the page.
async fn welcome(auth: Auth<User>, session: Session) -> laravel::Result<Response> {
    let user = auth.user().await?.map(|user| user.id);

    Ok(Response::new(Json(json!({
        "user": user,
        "status": session.get::<String>("status"),
    }))))
}
