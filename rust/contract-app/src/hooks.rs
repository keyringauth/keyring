//! The test hooks under /_keyring-test that contract/README.md specifies.
//! They're outside the web group: no session, cookies or CSRF token, so a
//! hook changes nothing about the browser a test simulates.

use laravel::db;
use laravel::http::{IntoResponse, Json, Request, Response, StatusCode};
use laravel::routing::Router;
use laravel::validation::InvalidInput;
use serde::Deserialize;
use serde_json::json;

pub fn routes(route: &mut Router) {
    route.prefix("/_keyring-test").group(|route| {
        route.post("/users", create_user);
    });
}

#[derive(Deserialize)]
struct NewUser {
    email: Option<String>,
    password: Option<String>,
    name: Option<String>,
}

const DEFAULT_PASSWORD: &str = "correct horse battery staple";

/// `POST /_keyring-test/users`: a user with a verified address, who can
/// sign in with a password.
async fn create_user(request: Request) -> laravel::Result<Response> {
    let input: NewUser = request.parse()?;

    let email = match input.email {
        Some(email) if email.contains('@') => email.to_lowercase(),
        Some(_) => {
            return Err(InvalidInput::new()
                .with("email", "The email field must be a valid email address.")
                .into());
        }
        None => format!(
            "user-{}@example.test",
            laravel::str::random(12).to_lowercase()
        ),
    };
    let password = input
        .password
        .unwrap_or_else(|| DEFAULT_PASSWORD.to_owned());
    let name = input.name.unwrap_or_else(|| "Contract User".to_owned());

    let taken = db::query!("SELECT id FROM users WHERE email = {email}")
        .select_one()
        .await?;
    if taken.is_some() {
        return Ok(conflict());
    }

    let hash = laravel::hash::make(&password).await?;
    let hash = hash.as_str();
    let now = laravel::now().strftime("%Y-%m-%d %H:%M:%S").to_string();

    let inserted = db::query!(
        "INSERT INTO users (name, email, email_verified_at, password, created_at, updated_at)
        VALUES ({name}, {email}, {now}, {hash}, {now}, {now})"
    )
    .insert()
    .await;

    match inserted {
        Ok(_) => Ok(
            Response::new(Json(json!({ "email": email, "password": password })))
                .with_status(StatusCode::CREATED),
        ),
        // Another request took the address between the check and the insert.
        Err(error) if db::is_unique_violation(&error) => Ok(conflict()),
        Err(error) => Err(error),
    }
}

fn conflict() -> Response {
    let body = Json(json!({ "message": "An account with that address already exists." }));

    Response::new(body)
        .with_status(StatusCode::CONFLICT)
        .into_response()
}
