//! The test hooks under /_keyring-test that contract/README.md specifies.
//! They're outside the web group: no session, cookies or CSRF token, so a
//! hook changes nothing about the browser a test simulates.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::db;
use laravel::http::{IntoResponse, Json, Request, Response, StatusCode};
use laravel::routing::Router;
use laravel::validation::InvalidInput;
use laravel_keyring::{KeyringConfig, PasskeyRecord, RecoveryCodes};
use serde_json::{Map, Value, json};

pub fn routes(route: &mut Router) {
    route.prefix("/_keyring-test").group(|route| {
        route.post("/users", create_user);
        route.post("/totp", add_totp);
        route.post("/email-code", add_email_code);
        route.post("/unregistered-factor", add_unregistered_factor);
        route.post("/recovery-codes", add_recovery_codes);
        route.post("/passkeys", add_passkey);
        route.post("/security-log", security_log);
        route.post("/session-records", session_records);
        route.post("/mail", mail);
        route.post("/password-hold", password_hold);
        route.post("/support", support);
        route.post("/name", rename);
        route.post("/partner-token", crate::partner::issue);
    });
}

/// `POST /_keyring-test/mail`: the email sent to an address, oldest first,
/// as the contract app's mailer kept it.
async fn mail(request: Request) -> laravel::Result<Response> {
    let input: Owner = request.parse()?;
    let Some(email) = input.email.map(|email| email.to_lowercase()) else {
        return Err(InvalidInput::new()
            .with("email", "The email field is required.")
            .into());
    };

    let kept = std::fs::read_to_string(crate::mail::path()).unwrap_or_default();
    let mail: Vec<Value> = kept
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|sent| {
            sent["to"]
                .as_array()
                .is_some_and(|to| to.iter().any(|to| to.as_str() == Some(email.as_str())))
        })
        .map(|sent| json!({ "subject": sent["subject"], "text": sent["text"], "html": sent["html"] }))
        .collect();

    Ok(Response::new(Json(json!({ "mail": mail }))))
}

#[laravel::input]
struct Hold {
    email: Option<String>,
    reason: Option<String>,
}

/// `POST /_keyring-test/password-hold`: hold the user until they choose a
/// new password, as `Keyring::requirePasswordChange()` does.
async fn password_hold(request: Request) -> laravel::Result<Response> {
    let input: Hold = request.parse()?;
    let Some(email) = input.email.map(|email| email.to_lowercase()) else {
        return Err(InvalidInput::new()
            .with("email", "The email field is required.")
            .into());
    };

    let Some(user) =
        laravel::auth::UserProvider::find_for_login(&crate::users::Users, &email).await?
    else {
        return Ok(
            Response::new(Json(json!({ "message": "No user has that address." })))
                .with_status(StatusCode::NOT_FOUND),
        );
    };

    let held = laravel_keyring::require_password_change(&user, input.reason.as_deref()).await?;

    Ok(Response::new(Json(json!({ "held": held }))).with_status(StatusCode::CREATED))
}

#[laravel::input]
struct Support {
    removes: Option<String>,
    #[serde(rename = "setsPassword")]
    sets_password: Option<bool>,
}

/// `POST /_keyring-test/support`: what a support tool does to an account:
/// force-remove all authenticators or one factor, and/or set a password
/// without knowing the current one, matching PHP's `TestHooksController::support`.
async fn support(request: Request) -> laravel::Result<Response> {
    let input: Support = request.parse()?;
    let id = match owner(&request).await? {
        Ok(id) => id,
        Err(missing) => return Ok(missing),
    };
    let Some(user) = laravel::auth::UserProvider::find(&crate::users::Users, &id).await? else {
        return Ok(
            Response::new(Json(json!({ "message": "No user has that address." })))
                .with_status(StatusCode::NOT_FOUND),
        );
    };

    match input.removes.as_deref() {
        None | Some("") => {}
        Some("all") => {
            laravel_keyring::force_remove_all_authenticators(&user).await?;
        }
        Some(factor) => {
            laravel_keyring::force_remove_authenticators(&user, factor).await?;
        }
    }

    let password = if input.sets_password == Some(true) {
        let password = format!(
            "support-{} orchard",
            laravel::str::random(10).to_lowercase()
        );
        laravel_keyring::set_password_without_current(&crate::users::Users, &user, &password)
            .await?;
        Some(password)
    } else {
        None
    };

    Ok(Response::new(Json(json!({ "password": password }))).with_status(StatusCode::CREATED))
}

#[laravel::input]
struct Rename {
    email: Option<String>,
    name: Option<String>,
}

/// `POST /_keyring-test/name`: give the user a new name, which the app's own
/// rules go by (who may sign in, who may have a password, the policy), as
/// the PHP app's hook renames them.
async fn rename(request: Request) -> laravel::Result<Response> {
    let input: Rename = request.parse()?;
    // Both fields are checked before the address is looked up, as the PHP
    // and Go apps check them.
    let mut errors = InvalidInput::new();
    if input.email.as_deref().is_none_or(str::is_empty) {
        errors.add("email", "The email field is required.");
    }
    let name = input.name.unwrap_or_default();
    if name.is_empty() {
        errors.add("name", "The name field is required.");
    } else if name.chars().count() > 255 {
        errors.add(
            "name",
            "The name field must not be greater than 255 characters.",
        );
    }
    if !errors.is_empty() {
        return Err(errors.into());
    }
    let id = match owner(&request).await? {
        Ok(id) => id,
        Err(missing) => return Ok(missing),
    };

    db::query!("UPDATE users SET name = {name} WHERE id = {id}")
        .update()
        .await?;

    Ok(Response::new(Json(json!({ "name": name }))).with_status(StatusCode::CREATED))
}

#[laravel::input]
struct NewUser {
    email: Option<String>,
    password: Option<String>,
    name: Option<String>,
}

const DEFAULT_PASSWORD: &str = "correct horse battery staple";

/// `POST /_keyring-test/users`: a user with a verified address, who can
/// sign in with a password, or in passwordless mode one with no password.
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
    // In passwordless mode, nobody has one.
    let password = (!crate::passwordless()).then(|| {
        input
            .password
            .unwrap_or_else(|| DEFAULT_PASSWORD.to_owned())
    });
    let name = input.name.unwrap_or_else(|| "Contract User".to_owned());

    let taken = db::query!("SELECT id FROM users WHERE email = {email}")
        .select_one()
        .await?;
    if taken.is_some() {
        return Ok(conflict());
    }

    let hash = match &password {
        Some(password) => Some(laravel::hash::make(password).await?.into_string()),
        None => None,
    };
    let now = stored_now();

    let inserted = db::query!(
        "INSERT INTO users (name, email, email_verified_at, password, created_at, updated_at)
        VALUES ({name}, {email}, {now}, {hash}, {now}, {now})"
    )
    .insert()
    .await;

    match inserted {
        Ok(_) => {
            let id = db::query!("SELECT id FROM users WHERE email = {email}")
                .scalar::<i64>()
                .await?;

            Ok(Response::new(Json(
                json!({ "id": id, "email": email, "password": password }),
            ))
            .with_status(StatusCode::CREATED))
        }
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

#[laravel::input]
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
    let (meta, is_default) = (r#"{"algorithm":"sha1"}"#, false);
    let now = added_at(&request)?;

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

/// `POST /_keyring-test/email-code`: an emailed code as a sign-in method,
/// confirmed, as if the user had added it: one row with no secret, as the
/// PHP package stores it. With `unconfirmed`, the row is left unconfirmed,
/// as an application's own code might leave one.
async fn add_email_code(request: Request) -> laravel::Result<Response> {
    let id = match owner(&request).await? {
        Ok(id) => id,
        Err(response) => return Ok(response),
    };
    let input: Map<String, Value> = request.parse().unwrap_or_default();
    let unconfirmed = match input.get("unconfirmed") {
        None => false,
        Some(Value::Bool(unconfirmed)) => *unconfirmed,
        Some(_) => {
            return Err(InvalidInput::new()
                .with(
                    "unconfirmed",
                    "The unconfirmed field must be true or false.",
                )
                .into());
        }
    };

    let row = laravel::str::ulid().to_string().to_lowercase();
    let kind = laravel::config()
        .section::<KeyringConfig>()
        .authenticatable_type
        .clone();
    let is_default = false;
    let now = added_at(&request)?;
    let confirmed_at = (!unconfirmed).then(|| now.clone());

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, is_default,
                confirmed_at, created_at, updated_at)
        VALUES ({row}, {kind}, {id}, 'email-code', 'Email', {is_default}, {confirmed_at}, {now},
            {now})"
    )
    .insert()
    .await?;

    Ok(Response::new(Json(json!({ "id": row }))).with_status(StatusCode::CREATED))
}

/// `POST /_keyring-test/unregistered-factor`: an authenticator of a factor
/// this contract app doesn't register ("legacy"), as another app sharing
/// the database might store.
async fn add_unregistered_factor(request: Request) -> laravel::Result<Response> {
    let id = match owner(&request).await? {
        Ok(id) => id,
        Err(response) => return Ok(response),
    };
    let input: Map<String, Value> = request.parse().unwrap_or_default();
    let unconfirmed = match input.get("unconfirmed") {
        None => false,
        Some(Value::Bool(unconfirmed)) => *unconfirmed,
        Some(_) => {
            return Err(InvalidInput::new()
                .with(
                    "unconfirmed",
                    "The unconfirmed field must be true or false.",
                )
                .into());
        }
    };

    let row = laravel::str::ulid().to_string().to_lowercase();
    let credential_id = format!("legacy-{row}");
    let kind = laravel::config()
        .section::<KeyringConfig>()
        .authenticatable_type
        .clone();
    let is_default = false;
    let now = added_at(&request)?;
    let confirmed_at = (!unconfirmed).then(|| now.clone());

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id,
                is_default, confirmed_at, created_at, updated_at)
        VALUES ({row}, {kind}, {id}, 'legacy', 'Legacy key', {credential_id}, {is_default},
            {confirmed_at}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(Response::new(Json(json!({ "id": row }))).with_status(StatusCode::CREATED))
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
    let is_default = false;
    let now = added_at(&request)?;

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

/// `POST /_keyring-test/passkeys`: a passkey whose private key the test
/// holds, registered without an enrollment: its credential ID and its P-256
/// public key as a JWK. Stored as the PHP package stores one added with
/// `none` attestation: user-verified, not backed up, a count of zero. The
/// answer is the user handle the key sends back when it signs.
async fn add_passkey(request: Request) -> laravel::Result<Response> {
    let input: Map<String, Value> = request.parse()?;
    let (credential_id, x, y) = passkey_input(&input)?;

    let id = match owner(&request).await? {
        Ok(id) => id,
        Err(response) => return Ok(response),
    };

    let user_handle = PasskeyRecord::user_handle(
        laravel::config().section::<KeyringConfig>(),
        request.encrypter()?,
        id,
    )
    .await?;
    let record = PasskeyRecord {
        credential_id: URL_SAFE_NO_PAD
            .decode(&credential_id)
            .map_err(|error| laravel::Error::msg(error.to_string()))?,
        public_key: PasskeyRecord::es256_key(&x, &y),
        user_handle: user_handle.clone(),
        transports: vec!["internal".to_owned()],
        counter: 0,
        user_verified: true,
        backup_eligible: false,
        backed_up: false,
    };

    let public_key = record.to_json();
    let row = laravel::str::ulid().to_string().to_lowercase();
    let kind = laravel::config()
        .section::<KeyringConfig>()
        .authenticatable_type
        .clone();
    let meta = r#"{"user_verified":true,"backup_eligible":false,"backed_up":false}"#;
    let (transports, aaguid) = (r#"["internal"]"#, "00000000-0000-0000-0000-000000000000");
    let is_default = false;
    let now = added_at(&request)?;

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id, public_key,
                sign_count, aaguid, transports, meta, is_default, confirmed_at, created_at, updated_at)
        VALUES ({row}, {kind}, {id}, 'passkey', 'Passkey', {credential_id}, {public_key}, 0,
            {aaguid}, {transports}, {meta}, {is_default}, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(Response::new(Json(json!({
        "userHandle": URL_SAFE_NO_PAD.encode(user_handle),
    })))
    .with_status(StatusCode::CREATED))
}

/// The passkey hook's fields, as the PHP contract app's rules take them, or
/// a 422 naming each one that's wrong.
fn passkey_input(input: &Map<String, Value>) -> laravel::Result<(String, [u8; 32], [u8; 32])> {
    let base64url = |value: &str, lengths: std::ops::RangeInclusive<usize>| {
        lengths.contains(&value.len())
            && value
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
    };
    let mut errors = InvalidInput::new();

    let credential_id = input
        .get("credentialId")
        .and_then(Value::as_str)
        .filter(|id| base64url(id, 16..=512));
    if credential_id.is_none() {
        errors.add(
            "credentialId",
            "The credential id field must be base64url, 16 to 512 characters.",
        );
    }

    let key = input.get("publicKey").and_then(Value::as_object);
    let field = |name: &str| key.and_then(|key| key.get(name)).and_then(Value::as_str);

    if field("kty") != Some("EC") {
        errors.add("publicKey.kty", "The public key must be an EC key.");
    }
    if field("crv") != Some("P-256") {
        errors.add("publicKey.crv", "The public key must be on P-256.");
    }

    let coordinate = |name: &str| -> Option<[u8; 32]> {
        let value = field(name).filter(|value| base64url(value, 43..=43))?;

        URL_SAFE_NO_PAD.decode(value).ok()?.try_into().ok()
    };
    let (x, y) = (coordinate("x"), coordinate("y"));

    if x.is_none() {
        errors.add(
            "publicKey.x",
            "The x coordinate must be 43 base64url characters.",
        );
    }
    if y.is_none() {
        errors.add(
            "publicKey.y",
            "The y coordinate must be 43 base64url characters.",
        );
    }

    match (credential_id, x, y) {
        (Some(id), Some(x), Some(y)) if errors.is_empty() => Ok((id.to_owned(), x, y)),
        _ => Err(errors.into()),
    }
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

#[derive(db::FromRow)]
struct LoggedEvent {
    kind: String,
    severity: String,
    factor: Option<String>,
    device_id: Option<String>,
    ip: Option<String>,
    user_agent: Option<String>,
    request_id: Option<String>,
    meta: Option<Value>,
    seen_at: Option<String>,
    created_at: String,
}

/// `POST /_keyring-test/security-log`: the user's rows in `keyring_events`,
/// oldest first, as the table holds them, for a test to check what was
/// logged. A read, so a `200`.
async fn security_log(request: Request) -> laravel::Result<Response> {
    let id = match owner(&request).await? {
        Ok(id) => id,
        Err(response) => return Ok(response),
    };
    let kind = laravel::config()
        .section::<KeyringConfig>()
        .authenticatable_type
        .clone();

    // The times as text, as they're stored, so a test sees the format the
    // other implementation reads.
    let rows = db::query!(
        "SELECT type AS kind, severity, factor, device_id, ip, user_agent, request_id, meta,
            CAST(seen_at AS TEXT) AS seen_at, CAST(created_at AS TEXT) AS created_at
        FROM keyring_events
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
        ORDER BY id"
    )
    .select_as::<LoggedEvent>()
    .await?;

    let events: Vec<Value> = rows
        .into_iter()
        .map(|row| {
            json!({
                "type": row.kind,
                "severity": row.severity,
                "factor": row.factor,
                "device_id": row.device_id,
                "ip": row.ip,
                "user_agent": row.user_agent,
                "request_id": row.request_id,
                // A JSON column, which SQLite hands back as text.
                "meta": match row.meta {
                    Some(Value::String(text)) => serde_json::from_str(&text).unwrap_or(Value::String(text)),
                    meta => meta.unwrap_or(Value::Null),
                },
                "seen_at": row.seen_at,
                "created_at": row.created_at,
            })
        })
        .collect();

    Ok(Response::new(Json(json!({ "events": events }))))
}

/// `POST /_keyring-test/session-records`: the user's records in
/// `keyring_sessions` that weren't replaced, oldest first, with the notes
/// the sweep reads: why each ended, and whether its end was announced. A
/// read, so a `200`.
async fn session_records(request: Request) -> laravel::Result<Response> {
    let id = match owner(&request).await? {
        Ok(id) => id.to_string(),
        Err(response) => return Ok(response),
    };

    let records: Vec<Value> = db::query!(
        "SELECT revoked_at, end_reason, announced_at, announce_attempts FROM keyring_sessions
        WHERE user_id = {id} AND replaced_by IS NULL
        ORDER BY authenticated_at, id"
    )
    .select()
    .await?
    .iter()
    .map(|row| {
        Ok(json!({
            "ended": row.try_get::<Option<i64>>("revoked_at")?.is_some(),
            "end_reason": row.try_get::<Option<String>>("end_reason")?,
            "announced": row.try_get::<Option<i64>>("announced_at")?.is_some(),
            "announce_attempts": row.try_get::<i64>("announce_attempts")?,
        }))
    })
    .collect::<laravel::Result<_>>()?;

    Ok(Response::new(Json(json!({ "records": records }))))
}

/// Now, as the PHP app's SQLite file stores times: `Y-m-d H:i:s` in UTC.
pub fn stored_now() -> String {
    laravel::now().strftime("%Y-%m-%d %H:%M:%S").to_string()
}

/// When an authenticator the hook adds was added, as a timestamp column
/// stores it: now, or `addedDaysAgo` days ago (0 to 3650), so a test can
/// have one the account has had long enough to be established. Anything
/// else there is a 422, as the PHP app's rule answers it.
fn added_at(request: &Request) -> laravel::Result<String> {
    let input: Map<String, Value> = request.parse().unwrap_or_default();

    let days = match input.get("addedDaysAgo") {
        None => 0,
        Some(value) => match value.as_i64().filter(|days| (0..=3650).contains(days)) {
            Some(days) => days,
            None => {
                return Err(InvalidInput::new()
                    .with(
                        "addedDaysAgo",
                        "The added days ago field must be a whole number of days, 0 to 3650.",
                    )
                    .into());
            }
        },
    };

    let at = laravel::now().timestamp().as_second() - days * 24 * 60 * 60;

    Ok(laravel::time::Timestamp::from_second(at)
        .map(|at| at.strftime("%Y-%m-%d %H:%M:%S").to_string())
        .unwrap_or_else(|_| stored_now()))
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
