//! The user's authenticators: the rows of `keyring_authenticators`, as the
//! PHP package's `UserKeyring` reads them, and the password, which has no
//! row of its own.

use laravel::db;
use serde_json::{Map, Value, json};

use super::factor::Factor;
use crate::config::KeyringConfig;

/// One way the user can prove who they are.
#[derive(Debug, Clone)]
pub(crate) struct Authenticator {
    /// The row's ID, or the factor's key for one with no row, like the
    /// password, as the PHP package's virtual authenticators have it.
    pub id: String,
    pub factor: Factor,
    pub name: String,
    pub is_default: bool,
    /// The secret, decrypted. `None` when there's none, or when it can't be
    /// decrypted with the application's keys: then nothing matches it.
    pub secret: Option<String>,
    pub meta: Map<String, Value>,
    /// A passkey's credential ID, base64url without padding, as the PHP
    /// package stores it.
    pub credential_id: Option<String>,
    /// How a passkey said the browser can reach it, such as `internal`: a
    /// hint passed on to the browser as it was stored.
    pub transports: Vec<String>,
}

impl Authenticator {
    /// The password, for a user who has one.
    fn password() -> Self {
        Self {
            id: Factor::Password.key().to_owned(),
            factor: Factor::Password,
            name: "Password".to_owned(),
            is_default: false,
            secret: None,
            meta: Map::new(),
            credential_id: None,
            transports: Vec::new(),
        }
    }

    /// Whether it has a row of its own.
    pub fn is_virtual(&self) -> bool {
        self.id == self.factor.key()
    }

    /// The recovery codes' keyed hashes, for a set of them. Empty once
    /// they're used up.
    pub fn hashes(&self) -> Vec<String> {
        self.secret
            .as_deref()
            .and_then(|secret| serde_json::from_str(secret).ok())
            .unwrap_or_default()
    }

    /// Whether it proves anything: a set of recovery codes with none left
    /// doesn't, so it's never offered.
    pub fn usable(&self) -> bool {
        self.factor != Factor::Recovery || !self.hashes().is_empty()
    }

    /// As the challenge page offers it, the PHP package's `present()`
    /// without when it was added or last used: the page is shown to
    /// whoever has the password, who has no call to learn when its owner
    /// was last here.
    pub fn present(&self) -> Value {
        let mut presented = json!({
            "factor": self.factor.key(),
            "id": if self.is_virtual() { None } else { Some(&self.id) },
            "name": self.name,
        });

        if self.factor == Factor::Recovery {
            presented["remaining"] = json!(self.hashes().len());
            presented["replace"] = json!(
                self.meta
                    .get(super::recovery::USED_AT)
                    .is_some_and(|used| !used.is_null())
            );
        }

        presented
    }
}

/// The user's confirmed authenticators, and their password if they have
/// one, in the order the PHP package offers them: their default first,
/// then by the factor's priority, then the oldest first.
///
/// Fails closed: rows for this user ID under any type but the configured
/// `authenticatable_type` mean the setting doesn't match what the PHP side
/// writes, and reading none would sign a user with a second factor in on
/// the password alone.
pub(crate) async fn load(
    config: &KeyringConfig,
    id: i64,
    has_password: bool,
) -> laravel::Result<Vec<Authenticator>> {
    let kind = &config.authenticatable_type;

    let rows = db::query!(
        "SELECT id, authenticatable_type, factor, name, secret, meta, is_default, credential_id,
            transports, CASE WHEN confirmed_at IS NULL THEN 0 ELSE 1 END AS confirmed
        FROM keyring_authenticators
        WHERE authenticatable_id = {id}
        ORDER BY created_at ASC, id ASC"
    )
    .select()
    .await?;

    let mut authenticators = Vec::new();

    if has_password {
        authenticators.push(Authenticator::password());
    }

    for row in &rows {
        let stored = row.try_get::<String>("authenticatable_type")?;

        if &stored != kind {
            return Err(laravel::Error::msg(format!(
                "Keyring refused to sign in user {id}: keyring_authenticators has rows for them under \
                 the type `{stored}`, but KeyringConfig::authenticatable_type is `{kind}`. Set it to the \
                 morph class the PHP package writes for this user model, or the user's second factor \
                 would be skipped."
            )));
        }

        if row.try_get::<i64>("confirmed")? != 1 {
            continue;
        }

        authenticators.push(Authenticator::from_row(row)?);
    }

    // A stable sort, so the oldest stays first among equals.
    authenticators.sort_by(|a, b| {
        b.is_default
            .cmp(&a.is_default)
            .then_with(|| b.factor.priority().cmp(&a.factor.priority()))
    });

    Ok(authenticators)
}

impl Authenticator {
    /// A row of `keyring_authenticators`, with at least the columns [`load`]
    /// selects.
    pub(crate) fn from_row(row: &db::AnyRow) -> laravel::Result<Self> {
        let meta = match row.try_get::<Option<Value>>("meta")? {
            Some(Value::Object(meta)) => meta,
            _ => Map::new(),
        };
        // A JSON list of strings, as Laravel's `array` cast writes it.
        let transports = match row.try_get::<Option<Value>>("transports")? {
            Some(Value::Array(transports)) => transports
                .into_iter()
                .filter_map(|transport| transport.as_str().map(str::to_owned))
                .collect(),
            _ => Vec::new(),
        };

        Ok(Self {
            id: row.try_get("id")?,
            factor: Factor::from_key(&row.try_get::<String>("factor")?),
            name: row.try_get("name")?,
            is_default: row.try_get("is_default")?,
            // Stored with the application key, as Laravel's `encrypted`
            // cast stores it.
            secret: row
                .try_get::<Option<String>>("secret")?
                .and_then(|secret| laravel::crypt::decrypt_string(&secret).ok()),
            meta,
            credential_id: row.try_get("credential_id")?,
            transports,
        })
    }
}

/// Note that the authenticator was just used.
pub(crate) async fn mark_used(authenticator: &Authenticator) -> laravel::Result<()> {
    if authenticator.is_virtual() {
        return Ok(());
    }

    let (id, now) = (&authenticator.id, laravel::now());

    db::query!(
        "UPDATE keyring_authenticators SET last_used_at = {now}, updated_at = {now} WHERE id = {id}"
    )
    .update()
    .await?;

    Ok(())
}

/// What [`consume`] hands its callback and writes back: the parts of a row
/// that something single-use is kept in.
#[derive(Debug, Clone, PartialEq)]
pub(crate) struct Stored {
    /// The secret, decrypted, as [`Authenticator::secret`] has it.
    pub secret: Option<String>,
    pub meta: Map<String, Value>,
    /// A passkey's credential record, as the PHP package stores it.
    pub public_key: Option<String>,
    pub sign_count: i64,
}

/// Use up something single-use on an authenticator, as the PHP package's
/// `Factor::consume()` does with a row lock: `spend` gets the row as it
/// stands now, and returns it as it's to be stored, or `None` when there's
/// nothing to spend. Two requests with the same code, or the same passkey
/// count, can't both pass.
///
/// The first statement writes the row, so it holds the row's lock (the
/// database's write lock on SQLite) until the transaction ends, and the
/// read after it sees whatever another request wrote first. That works the
/// same on every database laravel-rust supports, where a `FOR UPDATE` would
/// need SQL of its own for each.
pub(crate) async fn consume(
    authenticator: &Authenticator,
    spend: impl FnOnce(Stored) -> Option<Stored>,
) -> laravel::Result<bool> {
    let id = authenticator.id.clone();

    db::transaction(async move |tx| {
        let locked = db::query!(
            tx,
            "UPDATE keyring_authenticators SET updated_at = updated_at
            WHERE id = {id} AND confirmed_at IS NOT NULL"
        )
        .update()
        .await?;

        if locked == 0 {
            return Ok(false);
        }

        let Some(row) = db::query!(
            tx,
            "SELECT secret, meta, public_key, sign_count FROM keyring_authenticators WHERE id = {id}"
        )
        .select_one()
        .await?
        else {
            return Ok(false);
        };

        let before = Stored {
            secret: row
                .try_get::<Option<String>>("secret")?
                .and_then(|secret| laravel::crypt::decrypt_string(&secret).ok()),
            meta: match row.try_get::<Option<Value>>("meta")? {
                Some(Value::Object(meta)) => meta,
                _ => Map::new(),
            },
            public_key: row.try_get("public_key")?,
            sign_count: row.try_get("sign_count")?,
        };

        let Some(after) = spend(before.clone()) else {
            return Ok(false);
        };

        let now = laravel::now();
        let meta = Value::Object(after.meta);

        db::query!(
            tx,
            "UPDATE keyring_authenticators SET meta = {meta}, last_used_at = {now}, updated_at = {now}
            WHERE id = {id}"
        )
        .update()
        .await?;

        // Encrypted again only when it changed, so a secret is never
        // rewritten for nothing.
        if after.secret != before.secret {
            let secret = after
                .secret
                .map(|secret| laravel::crypt::encrypt_string(&secret))
                .transpose()?;

            db::query!(
                tx,
                "UPDATE keyring_authenticators SET secret = {secret} WHERE id = {id}"
            )
            .update()
            .await?;
        }

        if after.public_key != before.public_key || after.sign_count != before.sign_count {
            let (public_key, sign_count) = (after.public_key, after.sign_count);

            db::query!(
                tx,
                "UPDATE keyring_authenticators SET public_key = {public_key}, sign_count = {sign_count}
                WHERE id = {id}"
            )
            .update()
            .await?;
        }

        Ok(true)
    })
    .await
}
