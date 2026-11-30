//! The test hooks under /_keyring-test that contract/README.md specifies.
//! They're outside the web group: no session, cookies or CSRF token, so a
//! hook changes nothing about the browser a test simulates.

use laravel::db;
use laravel::http::{IntoResponse, Json, Request, Response, StatusCode};
use laravel::routing::Router;
use laravel::validation::InvalidInput;
use laravel_keyring::{KeyringConfig, RecoveryCodes};
use serde::Deserialize;
use serde_json::json;

pub fn routes(route: &mut Router) {
    route.prefix("/_keyring-test").group(|route| {
        route.post("/users", create_user);
        route.post("/totp", add_totp);
        route.post("/recovery-codes", add_recovery_codes);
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

#[derive(Deserialize)]
struct Owner {
    email: Option<String>,
}

/// `POST /_keyring-test/totp`: an authenticator app, set up and confirmed,
/// and the secret it makes its codes from, stored as the PHP package stores
/// it: encrypted with the application key.
async fn add_totp(request: Request) -> laravel::Result<Response> {
    let id = match owner(&request).await? {
        Ok(id) => id,
        Err(response) => return Ok(response),
    };

    let secret = base32(&random_bytes::<20>()?);
    let encrypted = laravel::crypt::encrypt_string(&secret)?;
    let row = laravel::str::ulid().to_string().to_lowercase();
    let kind = laravel::config()
        .section::<KeyringConfig>()
        .authenticatable_type
        .clone();
    let (meta, is_default, now) = (r#"{"algorithm":"sha1"}"#, false, laravel::now());

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, meta, is_default,
                confirmed_at, created_at, updated_at)
        VALUES ({row}, {kind}, {id}, 'totp', 'Authenticator app', {encrypted}, {meta},
            {is_default}, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(Response::new(Json(json!({
        "secret": secret,
        "algorithm": "SHA1",
        "digits": 6,
        "period": 30,
    })))
    .with_status(StatusCode::CREATED))
}

/// `POST /_keyring-test/recovery-codes`: a set of recovery codes, stored as
/// the PHP package stores them: their keyed hashes, as a JSON list
/// encrypted with the application key.
async fn add_recovery_codes(request: Request) -> laravel::Result<Response> {
    let id = match owner(&request).await? {
        Ok(id) => id,
        Err(response) => return Ok(response),
    };

    let set = RecoveryCodes::generate(request.encrypter()?)?;
    let encrypted = laravel::crypt::encrypt_string(&set.secret)?;
    let row = laravel::str::ulid().to_string().to_lowercase();
    let kind = laravel::config()
        .section::<KeyringConfig>()
        .authenticatable_type
        .clone();
    let (is_default, now) = (false, laravel::now());

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, is_default,
                confirmed_at, created_at, updated_at)
        VALUES ({row}, {kind}, {id}, 'recovery', 'Recovery codes', {encrypted}, {is_default},
            {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(Response::new(Json(json!({ "codes": set.codes }))).with_status(StatusCode::CREATED))
}

/// The ID of the user the request's `email` names, or the answer when it
/// names nobody: a 422 without one, a 404 for an address with no account.
async fn owner(request: &Request) -> laravel::Result<Result<i64, Response>> {
    let input: Owner = request.parse()?;
    let Some(email) = input.email.filter(|email| !email.is_empty()) else {
        return Err(InvalidInput::new()
            .with("email", "The email field is required.")
            .into());
    };
    let email = email.to_lowercase();

    let found = db::query!("SELECT id FROM users WHERE email = {email}")
        .select_one()
        .await?;

    Ok(match found {
        Some(row) => Ok(row.try_get::<i64>("id")?),
        None => Err(
            Response::new(Json(json!({ "message": "Nobody has that address." })))
                .with_status(StatusCode::NOT_FOUND),
        ),
    })
}

fn random_bytes<const N: usize>() -> laravel::Result<[u8; N]> {
    let mut bytes = [0_u8; N];
    getrandom::fill(&mut bytes).map_err(|error| laravel::Error::msg(error.to_string()))?;

    Ok(bytes)
}

/// RFC 4648 base32, without padding: 20 bytes are 32 characters, as the PHP
/// contract app's secrets are.
fn base32(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

    let mut encoded = String::new();
    let (mut buffer, mut bits) = (0_u32, 0_u32);

    for byte in bytes {
        buffer = (buffer << 8) | u32::from(*byte);
        bits += 8;

        while bits >= 5 {
            bits -= 5;
            encoded.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
        }
    }

    if bits > 0 {
        encoded.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }

    encoded
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_is_rfc_4648() {
        assert_eq!(base32(b"foobar"), "MZXW6YTBOI");
        assert_eq!(base32(&[0; 20]).len(), 32);
    }
}
