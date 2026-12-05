//! The contract app's own sign-out, in the web group, as contract/README.md
//! specifies it: `POST /contract/logout` calls `Auth::logout` past Keyring,
//! as the PHP app's calls `Auth::logout()`.

use laravel::auth::Auth;
use laravel::http::StatusCode;
use laravel::routing::Router;

use crate::users::User;

pub fn routes(route: &mut Router) {
    route.post("/contract/logout", logout);
}

/// `POST /contract/logout`: signs the browser out and answers `204`.
async fn logout(auth: Auth<User>) -> laravel::Result<StatusCode> {
    auth.logout().await?;

    Ok(StatusCode::NO_CONTENT)
}
