//! Keyring's registry of signed-in sessions, the `keyring_sessions` table,
//! so a user can list where they're signed in on any session driver.
//!
//! Each record has a handle of its own, never the session ID: the ID is the
//! cookie's secret, and the handle is what the sessions list shows and what a
//! revocation names.

use laravel::db;
use serde_json::Value;

/// The session key that holds the handle of the browser's record.
pub const HANDLE_KEY: &str = "keyring_session";

/// Who a record belongs to, as the table keeps it: the user's ID as text and
/// the user type, the PHP package's morph class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Owner {
    pub id: String,
    pub kind: String,
}

impl Owner {
    /// The owner from the user's ID as it serializes, a number or a string.
    pub fn new(id: &Value, kind: &str) -> Self {
        let id = match id {
            Value::String(id) => id.clone(),
            other => other.to_string(),
        };

        Self {
            id,
            kind: kind.to_owned(),
        }
    }
}

/// A new record's details, from the sign-in request.
#[derive(Debug, Clone)]
pub struct Started<'a> {
    pub owner: &'a Owner,
    pub guard: &'a str,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub now: i64,
    pub expires_at: i64,
}

/// A record in the list of where a user is signed in.
#[derive(Debug, Clone, db::FromRow)]
pub struct Record {
    pub id: String,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub authenticated_at: i64,
    pub last_activity_at: i64,
    pub expires_at: i64,
    pub remembered: bool,
}

/// A new handle: 32 random bytes as 64 lowercase hex characters, as the
/// PHP package makes them.
pub fn new_handle() -> laravel::Result<String> {
    let mut bytes = [0_u8; 32];
    getrandom::fill(&mut bytes).map_err(|error| laravel::Error::msg(error.to_string()))?;

    Ok(hex::encode(bytes))
}

/// Record a session that just signed in, and return its handle.
pub async fn start(started: Started<'_>) -> laravel::Result<String> {
    let handle = new_handle()?;
    let Started {
        owner,
        guard,
        ip,
        user_agent,
        now,
        expires_at,
    } = started;
    let (id, user_id, user_type) = (&handle, &owner.id, &owner.kind);

    db::query!(
        "INSERT INTO keyring_sessions
            (id, user_id, user_type, guard, ip, user_agent, authenticated_at, last_activity_at, expires_at, origin)
        VALUES ({id}, {user_id}, {user_type}, {guard}, {ip}, {user_agent}, {now}, {now}, {expires_at}, {id})"
    )
    .insert()
    .await?;

    Ok(handle)
}

/// End a record, for the reason given, such as `logged_out`. A record that
/// has already ended keeps the reason it ended for.
pub async fn end(handle: &str, reason: &str, now: i64) -> laravel::Result<()> {
    db::query!(
        "UPDATE keyring_sessions SET revoked_at = {now}, end_reason = {reason}
        WHERE id = {handle} AND revoked_at IS NULL"
    )
    .update()
    .await?;

    Ok(())
}

/// The owner's records that haven't ended, most recently active first.
pub async fn active(owner: &Owner, now: i64) -> laravel::Result<Vec<Record>> {
    let (user_id, user_type) = (&owner.id, &owner.kind);

    db::query!(
        "SELECT id, ip, user_agent, authenticated_at, last_activity_at, expires_at, remembered
        FROM keyring_sessions
        WHERE user_type = {user_type} AND user_id = {user_id}
            AND revoked_at IS NULL AND replaced_by IS NULL AND expires_at > {now}
        ORDER BY last_activity_at DESC"
    )
    .select_as::<Record>()
    .await
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn handles_are_64_lowercase_hex_characters() {
        let handle = new_handle().unwrap();

        assert_eq!(handle.len(), 64);
        assert!(
            handle
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        );
        assert_ne!(handle, new_handle().unwrap());
    }

    #[test]
    fn owners_keep_ids_as_text_whatever_their_type() {
        assert_eq!(Owner::new(&json!(42), "users").id, "42");
        assert_eq!(Owner::new(&json!("01JD5"), "users").id, "01JD5");
    }
}
