//! The user's authenticators: the rows of `keyring_authenticators`, as the
//! PHP package's `UserKeyring` reads them, and the password, which has no
//! row of its own.

use laravel::db;
use serde_json::{Map, Value, json};

use super::factor::Factor;
use crate::config::KeyringConfig;

/// One way the user can prove who they are.
#[derive(Clone)]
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
    /// When it was added, in seconds since the epoch: when the account
    /// starts counting on it (see `authenticator_changes.established_after`).
    /// For the password, when a first one was set from a session, if one
    /// was; `None` for any other, which is established.
    pub created_at: Option<i64>,
    /// When it last signed the user in or confirmed a change.
    pub last_used_at: Option<i64>,
    /// How a key's AAGUID was checked against a trusted root, its
    /// attestation type, or `None` when it's only what the key reported.
    pub attestation: Option<String>,
}

// By hand, so the decrypted secret never reaches a log through `{:?}`.
impl std::fmt::Debug for Authenticator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Authenticator")
            .field("id", &self.id)
            .field("factor", &self.factor)
            .field("name", &self.name)
            .field("is_default", &self.is_default)
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("meta", &self.meta)
            .field("credential_id", &self.credential_id)
            .field("transports", &self.transports)
            .field("created_at", &self.created_at)
            .field("last_used_at", &self.last_used_at)
            .field("attestation", &self.attestation)
            .finish()
    }
}

impl Authenticator {
    /// The password, for a user who has one.
    pub(crate) fn password() -> Self {
        Self {
            id: Factor::Password.key().to_owned(),
            factor: Factor::Password,
            name: "Password".to_owned(),
            is_default: false,
            secret: None,
            meta: Map::new(),
            credential_id: None,
            transports: Vec::new(),
            created_at: None,
            last_used_at: None,
            attestation: None,
        }
    }

    /// The emailed code every user has while the codes sign in
    /// ([`EmailCodes::as_sign_in`](crate::config::EmailCodes::as_sign_in)),
    /// with no row of its own, as the PHP package's virtual one.
    pub(crate) fn email_code() -> Self {
        Self {
            id: Factor::EmailCode.key().to_owned(),
            factor: Factor::EmailCode,
            name: "Email".to_owned(),
            ..Self::password()
        }
    }

    /// As a page that manages them shows it, the PHP package's `present()`:
    /// with when it was added and last used, so the owner can spot one they
    /// didn't add.
    /// `email` is the user's address, which an emailed code's hint shows.
    pub fn present_managed(&self, email: Option<&str>, config: &KeyringConfig) -> Value {
        let time = |seconds: Option<i64>| seconds.and_then(crate::http::iso8601);
        let mut presented = json!({
            "factor": self.factor.key(),
            "id": if self.is_virtual() { None } else { Some(&self.id) },
            "name": self.name,
            "createdAt": if self.is_virtual() { None } else { time(self.created_at) },
            "lastUsedAt": time(self.last_used_at),
        });

        if let (Value::Object(presented), Value::Object(base)) =
            (&mut presented, self.present(email, config))
        {
            for (key, value) in base {
                presented.entry(key).or_insert(value);
            }
        }

        presented
    }

    /// Whether it has a row of its own.
    pub fn is_virtual(&self) -> bool {
        self.id == self.factor.key()
    }

    /// The recovery codes' hashes, for a set of them. Empty once
    /// they're used up.
    pub fn hashes(&self) -> Vec<String> {
        self.secret
            .as_deref()
            .and_then(|secret| serde_json::from_str(secret).ok())
            .unwrap_or_default()
    }

    /// The provider a single sign-on link was made with, by its name in the
    /// config.
    pub fn link_provider(&self) -> Option<&str> {
        (self.factor == Factor::Sso)
            .then(|| self.meta.get("provider").and_then(Value::as_str))
            .flatten()
    }

    /// The issuer a single sign-on link came from, as kept in `meta`.
    pub fn link_issuer(&self) -> Option<&str> {
        (self.factor == Factor::Sso)
            .then(|| self.meta.get("issuer").and_then(Value::as_str))
            .flatten()
    }

    /// Whether it proves anything: a set of recovery codes with none left
    /// doesn't, so it's never offered.
    pub fn usable(&self) -> bool {
        self.factor != Factor::Recovery || !self.hashes().is_empty()
    }

    /// As the challenge page offers it, the PHP package's `present()`
    /// without when it was added or last used: the page is shown to
    /// whoever has the password, who has no call to learn when its owner
    /// was last here. An emailed code adds a `hint` of the address it goes
    /// to, from `email`, the user's, as the PHP package's `EmailCode`
    /// does.
    pub fn present(&self, email: Option<&str>, config: &KeyringConfig) -> Value {
        let mut presented = json!({
            "factor": self.factor.key(),
            "id": if self.is_virtual() { None } else { Some(&self.id) },
            "name": self.name,
        });

        if self.factor == Factor::EmailCode {
            presented["hint"] = json!(crate::codes::mask_address(email.unwrap_or_default()));
        }

        if self.factor == Factor::Recovery {
            presented["remaining"] = json!(self.hashes().len());
            presented["replace"] = json!(
                self.meta
                    .get(super::recovery::USED_AT)
                    .is_some_and(|used| !used.is_null())
            );
        }

        // A link says which provider, and the address it had there last
        // time, as the PHP package's `SingleSignOn::present()`.
        if self.factor == Factor::Sso {
            let provider = crate::sso::provider_name_of(config, self)
                .map(Value::String)
                .or_else(|| self.meta.get("provider").cloned())
                .unwrap_or(Value::Null);
            presented["provider"] = provider;
            presented["email"] = self.meta.get("email").cloned().unwrap_or(Value::Null);
        }

        presented
    }
}

/// The account's `keyring_sign_in_changes` timestamps, if any row exists.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct SignInChange {
    pub changed_at: Option<i64>,
    pub password_set_at: Option<i64>,
}

/// Read the account's `keyring_sign_in_changes` row, if any.
pub(crate) async fn sign_in_change(
    config: &KeyringConfig,
    id: i64,
) -> laravel::Result<SignInChange> {
    let kind = &config.authenticatable_type;
    let rows = db::query!(
        "SELECT changed_at, password_set_at FROM keyring_sign_in_changes
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
    )
    .select()
    .await?;

    let Some(row) = rows.first() else {
        return Ok(SignInChange::default());
    };

    Ok(SignInChange {
        changed_at: row
            .try_get::<Option<laravel::time::Timestamp>>("changed_at")?
            .map(laravel::time::Timestamp::as_second),
        password_set_at: row
            .try_get::<Option<laravel::time::Timestamp>>("password_set_at")?
            .map(laravel::time::Timestamp::as_second),
    })
}

/// When the account last lost something it counted on, if recorded.
pub(crate) async fn changed_at(config: &KeyringConfig, id: i64) -> laravel::Result<Option<i64>> {
    Ok(sign_in_change(config, id).await?.changed_at)
}

/// The user's confirmed authenticators, their password if they have one,
/// and the emailed code while the codes sign in (in place of any stored
/// one), in the order the PHP package offers them: their default first,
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
    load_rows(config, id, has_password, true).await
}

/// The user's unconfirmed authenticators, which nothing signs in with or
/// counts, read as [`load`] reads the confirmed ones, for a forced removal
/// to take away too.
pub(crate) async fn load_unconfirmed(
    config: &KeyringConfig,
    id: i64,
) -> laravel::Result<Vec<Authenticator>> {
    load_rows(config, id, false, false).await
}

/// Every WebAuthn key the user has, confirmed or not: the rows with a public
/// key, which only a key has. A key under a factor this application doesn't
/// register counts too, such as a security key the PHP package added while
/// security keys are off here, and a single sign-on link never does, though
/// it has a credential ID.
pub(crate) async fn load_keys(
    config: &KeyringConfig,
    id: i64,
) -> laravel::Result<Vec<Authenticator>> {
    let kind = &config.authenticatable_type;

    db::query!(
        "SELECT id, factor, name, secret, meta, is_default, credential_id, transports, created_at,
            last_used_at, attestation
        FROM keyring_authenticators
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
            AND public_key IS NOT NULL AND credential_id IS NOT NULL
        ORDER BY created_at ASC, id ASC"
    )
    .select()
    .await?
    .iter()
    .map(Authenticator::from_row)
    .collect()
}

/// Every stored row in `keyring_authenticators` for this owner, confirmed or
/// unconfirmed, including stored `email-code` rows while emailed codes sign in,
/// for forced removal and email-change revert.
pub(crate) async fn load_all_stored(
    config: &KeyringConfig,
    id: i64,
) -> laravel::Result<Vec<Authenticator>> {
    let kind = &config.authenticatable_type;

    let rows = db::query!(
        "SELECT id, factor, name, secret, meta, is_default, credential_id,
            transports, created_at, last_used_at, attestation
        FROM keyring_authenticators
        WHERE authenticatable_type = {kind} AND authenticatable_id = {id}
        ORDER BY created_at ASC, id ASC"
    )
    .select()
    .await?;

    let mut authenticators = Vec::with_capacity(rows.len());
    for row in &rows {
        let mut authenticator = Authenticator::from_row(row)?;
        if !config.registers(&authenticator.factor) {
            authenticator.factor = Factor::Other(authenticator.factor.key().to_owned());
        }
        authenticators.push(authenticator);
    }

    Ok(authenticators)
}

async fn load_rows(
    config: &KeyringConfig,
    id: i64,
    has_password: bool,
    confirmed: bool,
) -> laravel::Result<Vec<Authenticator>> {
    let kind = &config.authenticatable_type;

    let rows = db::query!(
        "SELECT id, authenticatable_type, factor, name, secret, meta, is_default, credential_id,
            transports, created_at, last_used_at, attestation,
            CASE WHEN confirmed_at IS NULL THEN 0 ELSE 1 END AS confirmed
        FROM keyring_authenticators
        WHERE authenticatable_id = {id}
        ORDER BY created_at ASC, id ASC"
    )
    .select()
    .await?;

    let mut authenticators = Vec::new();

    // Only while the application has the password factor, as the PHP
    // package's `Password::authenticators()` only runs once it's registered.
    if has_password && config.registers(&Factor::Password) {
        // Dated when set from a session without proving the previous one,
        // which isn't established until it's had a while, as the PHP package's
        // `UserKeyring::datePassword()` reads it.
        let set_at = db::query!(
            "SELECT password_set_at FROM keyring_sign_in_changes
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
        )
        .scalar::<Option<laravel::time::Timestamp>>()
        .await?
        .flatten();

        authenticators.push(Authenticator {
            created_at: set_at.map(laravel::time::Timestamp::as_second),
            ..Authenticator::password()
        });
    }

    // Every user has it, whatever rows are stored, as the PHP package's
    // `EmailCode::asSignIn()` makes it a virtual one.
    let email_sign_in = crate::config::EmailCodes::signs_in(config);

    if email_sign_in && confirmed {
        authenticators.push(Authenticator::email_code());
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

        if (row.try_get::<i64>("confirmed")? == 1) != confirmed {
            continue;
        }

        let mut authenticator = Authenticator::from_row(row)?;

        if email_sign_in && authenticator.factor == Factor::EmailCode {
            continue;
        }

        // One of a factor this application doesn't have, such as security
        // keys while they're off, can't be checked: it's kept as unknown,
        // which refuses the sign in rather than skipping it.
        if !config.registers(&authenticator.factor) {
            authenticator.factor = Factor::Other(authenticator.factor.key().to_owned());
        }

        authenticators.push(authenticator);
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
    pub(crate) fn from_row(row: &db::Row) -> laravel::Result<Self> {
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
            created_at: row
                .try_get::<Option<laravel::time::Timestamp>>("created_at")?
                .map(laravel::time::Timestamp::as_second),
            last_used_at: row
                .try_get::<Option<laravel::time::Timestamp>>("last_used_at")?
                .map(laravel::time::Timestamp::as_second),
            attestation: row.try_get("attestation")?,
        })
    }
}

/// Note that the authenticator was just used, as the PHP package's
/// `markAsUsed()`: for a factor that spends nothing on its own row, such as
/// a code factor, whose codes are kept in the cache. One with no row of its
/// own has nothing to note.
pub(crate) async fn mark_used(authenticator: &Authenticator) -> laravel::Result<()> {
    if authenticator.is_virtual() {
        return Ok(());
    }

    let id = authenticator.id.clone();
    let now = crate::time::now();

    db::query!(
        "UPDATE keyring_authenticators SET last_used_at = {now}, updated_at = {now}
        WHERE id = {id}"
    )
    .update()
    .await?;

    Ok(())
}

/// What [`consume`] hands its callback and writes back: the parts of a row
/// that something single-use is kept in.
#[derive(Clone, PartialEq)]
pub(crate) struct Stored {
    /// The secret, decrypted, as [`Authenticator::secret`] has it.
    pub secret: Option<String>,
    pub meta: Map<String, Value>,
    /// A passkey's credential record, as the PHP package stores it.
    pub public_key: Option<String>,
    pub sign_count: i64,
}

// By hand, so the decrypted secret never reaches a log through `{:?}`.
impl std::fmt::Debug for Stored {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Stored")
            .field("secret", &self.secret.as_ref().map(|_| "[redacted]"))
            .field("meta", &self.meta)
            .field("public_key", &self.public_key)
            .field("sign_count", &self.sign_count)
            .finish()
    }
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
/// same on every database Laravel for Rust supports, where a `FOR UPDATE` would
/// need SQL of its own for each. The race-freedom rests on that write being
/// first: a read ahead of it could see a row another request is about to
/// change. Whether the row exists is the read's to say, not the write's
/// affected-row count, which MySQL reports as 0 for a write that changes
/// nothing.
pub(crate) async fn consume(
    authenticator: &Authenticator,
    spend: impl FnOnce(Stored) -> Option<Stored>,
) -> laravel::Result<bool> {
    consume_row(authenticator.id.clone(), spend).await
}

/// [`consume`], for the row with this ID.
pub(crate) async fn consume_row(
    id: String,
    spend: impl FnOnce(Stored) -> Option<Stored>,
) -> laravel::Result<bool> {
    db::transaction(async move |tx| {
        db::query!(
            tx,
            "UPDATE keyring_authenticators SET updated_at = updated_at
            WHERE id = {id} AND confirmed_at IS NOT NULL"
        )
        .update()
        .await?;

        let Some(row) = db::query!(
            tx,
            "SELECT secret, meta, public_key, sign_count FROM keyring_authenticators
            WHERE id = {id} AND confirmed_at IS NOT NULL"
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

        let now = crate::time::now();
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

#[cfg(test)]
mod tests {
    use laravel::Application;

    use super::*;
    use crate::login::recovery::{self, RecoveryCodes};
    use crate::login::totp::{self, Algorithm};
    use crate::test_support::{self, Shared, Table};

    const SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";
    const KIND: &str = "App\\Models\\User";

    fn configure() -> laravel::foundation::ApplicationBuilder {
        Application::configure()
            .for_testing(env!("CARGO_MANIFEST_DIR"))
            .with_migrations(crate::provider::migrations())
    }

    fn app() -> Application {
        let app = configure()
            .with_envs(test_support::database::refreshed())
            .refresh_database()
            .create();
        app.freeze_second();
        app
    }

    /// Requests on connections of their own, which commit as they would in
    /// production.
    fn shared() -> Application {
        let app = test_support::shared(configure());
        app.freeze_second();
        app
    }

    /// Give user 1 an authenticator.
    async fn insert(factor: &str, secret: &str, meta: Value) -> laravel::Result<()> {
        insert_for(1, factor, secret, meta).await?;

        Ok(())
    }

    /// Give the user an authenticator, and return its ID.
    async fn insert_for(
        user: i64,
        factor: &str,
        secret: &str,
        meta: Value,
    ) -> laravel::Result<String> {
        let row = laravel::str::ulid().to_string().to_lowercase();
        let secret = laravel::crypt::encrypt_string(secret)?;
        let now = crate::time::now();

        db::query!(
            "INSERT INTO keyring_authenticators
                (id, authenticatable_type, authenticatable_id, factor, name, secret, meta, confirmed_at,
                    created_at, updated_at)
            VALUES ({row}, {KIND}, {user}, {factor}, 'Test', {secret}, {meta}, {now}, {now}, {now})"
        )
        .insert()
        .await?;

        Ok(row)
    }

    /// User 1's one authenticator, loaded afresh.
    async fn loaded() -> laravel::Result<Authenticator> {
        loaded_for(1).await
    }

    /// The user's one authenticator, loaded afresh.
    async fn loaded_for(user: i64) -> laravel::Result<Authenticator> {
        let config = KeyringConfig::default();
        let mut found = load(&config, user, false).await?;

        assert_eq!(found.len(), 1);

        Ok(found.remove(0))
    }

    fn current_code() -> String {
        let key = totp::base32_decode(SECRET).unwrap();

        totp::code_at(
            &key,
            Algorithm::Sha1,
            totp::timestep(crate::login::unix_now()),
        )
    }

    #[laravel::test(app = app)]
    async fn a_stale_copy_cant_spend_a_code_again(_app: Application) -> laravel::Result<()> {
        insert("totp", SECRET, json!({ "algorithm": "sha1" })).await?;
        let (first, stale) = (loaded().await?, loaded().await?);
        let code = current_code();

        assert!(totp::verify(&first, &code, 0).await?);
        // The copy still says the step is free, so only the check on the
        // locked row stops it.
        assert!(!totp::verify(&stale, &code, 0).await?);
        assert!(!totp::verify(&loaded().await?, &code, 0).await?);

        Ok(())
    }

    #[laravel::test(app = app)]
    async fn a_stale_copy_cant_spend_a_recovery_code_again(
        _app: Application,
    ) -> laravel::Result<()> {
        let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
        let set = RecoveryCodes::generate(&encrypter)?;
        insert("recovery", &set.secret, json!({})).await?;
        let (first, stale) = (loaded().await?, loaded().await?);

        // Each says how many are left once it's spent.
        assert_eq!(
            recovery::verify(&first, &set.codes[0], &encrypter).await?,
            Some(7)
        );
        assert_eq!(
            recovery::verify(&stale, &set.codes[0], &encrypter).await?,
            None
        );
        // The rest of the set is still good.
        assert_eq!(
            recovery::verify(&stale, &set.codes[1], &encrypter).await?,
            Some(6)
        );

        Ok(())
    }

    // A set another package kept as bcrypt hashes, beside Keyring's own.
    #[laravel::test(app = app)]
    async fn an_imported_recovery_code_is_spent_once_beside_keyrings_own(
        _app: Application,
    ) -> laravel::Result<()> {
        let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
        let set = RecoveryCodes::generate(&encrypter)?;
        let codes = ["aBcDeFgHi1-JkLmNoPqR2", "sTuVwXyZa3-bCdEfGhIj4"];
        let hashes = [
            laravel::hash::make(codes[0]).await?.into_string(),
            laravel::hash::make(codes[1])
                .await?
                .into_string()
                .replacen("$2y$", "$2b$", 1),
        ];
        let mut mixed: Vec<String> =
            serde_json::from_str(&RecoveryCodes::secret_for_hashes(&hashes)?)?;
        mixed.extend(serde_json::from_str::<Vec<String>>(&set.secret)?);
        insert("recovery", &serde_json::to_string(&mixed)?, json!({})).await?;
        let (first, stale) = (loaded().await?, loaded().await?);
        let left = async |authenticator, code: &str| {
            recovery::verify(authenticator, code, &encrypter).await
        };

        for wrong in [
            "aBcDeFgHi1-JkLmNoPqR3",
            "abcdefghi1-jklmnopqr2",
            "aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aa",
        ] {
            assert_eq!(left(&first, wrong).await?, None, "{wrong}");
        }
        assert_eq!(left(&first, " aBcDeFgHi1-JkLmNoPqR2\n").await?, Some(9));
        assert_eq!(left(&stale, codes[0]).await?, None);
        let reloaded = loaded().await?;
        assert_eq!(left(&reloaded, codes[0]).await?, None);
        // The rest of the set is still good, of either kind.
        assert_eq!(left(&stale, codes[1]).await?, Some(8));
        assert_eq!(left(&stale, &set.codes[0]).await?, Some(7));

        Ok(())
    }

    #[laravel::test(app = app)]
    async fn an_authenticator_confirmed_no_more_cant_be_spent(
        _app: Application,
    ) -> laravel::Result<()> {
        insert("totp", SECRET, json!({})).await?;
        let stale = loaded().await?;

        db::query!("UPDATE keyring_authenticators SET confirmed_at = NULL")
            .update()
            .await?;

        assert!(!totp::verify(&stale, &current_code(), 0).await?);

        Ok(())
    }

    // Both requests have loaded the authenticator and checked the code
    // against what they loaded before either reaches the row, held by the
    // test until both wait on it: only the check on the locked row stops
    // the second.
    #[laravel::test(app = shared)]
    async fn two_requests_spending_one_code_at_once_get_it_once(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let user = test_support::fresh_id();
        let row = insert_for(user, "totp", SECRET, json!({})).await?;
        let (one, two) = (loaded_for(user).await?, loaded_for(user).await?);
        let code = current_code();

        let spent = test_support::race(
            Table::Authenticators,
            &row,
            totp::verify(&one, &code, 0),
            totp::verify(&two, &code, 0),
        )
        .await?;

        assert_eq!(spent, 1);

        Ok(())
    }

    #[laravel::test(app = shared)]
    async fn two_requests_spending_one_recovery_code_at_once_get_it_once(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
        let set = RecoveryCodes::generate(&encrypter)?;
        let user = test_support::fresh_id();
        let row = insert_for(user, "recovery", &set.secret, json!({})).await?;
        let (one, two) = (loaded_for(user).await?, loaded_for(user).await?);

        let spent = test_support::race(
            Table::Authenticators,
            &row,
            async {
                Ok(recovery::verify(&one, &set.codes[0], &encrypter)
                    .await?
                    .is_some())
            },
            async {
                Ok(recovery::verify(&two, &set.codes[0], &encrypter)
                    .await?
                    .is_some())
            },
        )
        .await?;

        assert_eq!(spent, 1);
        // The rest of the set is still good.
        assert!(
            recovery::verify(&loaded_for(user).await?, &set.codes[1], &encrypter)
                .await?
                .is_some()
        );

        Ok(())
    }

    #[laravel::test(app = shared)]
    async fn two_requests_spending_one_imported_recovery_code_at_once_get_it_once(
        app: Application,
    ) -> laravel::Result<()> {
        let _shared = Shared::start(&app).await;
        let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
        let code = "aBcDeFgHi1-JkLmNoPqR2";
        let secret =
            RecoveryCodes::secret_for_hashes(&[laravel::hash::make(code).await?.as_str()])?;
        let user = test_support::fresh_id();
        let row = insert_for(user, "recovery", &secret, json!({})).await?;
        let (one, two) = (loaded_for(user).await?, loaded_for(user).await?);

        let spent = test_support::race(
            Table::Authenticators,
            &row,
            async { Ok(recovery::verify(&one, code, &encrypter).await?.is_some()) },
            async { Ok(recovery::verify(&two, code, &encrypter).await?.is_some()) },
        )
        .await?;

        assert_eq!(spent, 1);

        Ok(())
    }

    #[test]
    fn debug_leaves_the_secret_out() {
        let authenticator = Authenticator {
            secret: Some("hunter2-secret".to_owned()),
            ..Authenticator::password()
        };
        let stored = Stored {
            secret: Some("hunter2-secret".to_owned()),
            meta: Map::new(),
            public_key: None,
            sign_count: 0,
        };
        let set = RecoveryCodes {
            codes: vec!["plain-code".to_owned()],
            secret: "hunter2-secret".to_owned(),
        };

        for shown in [
            format!("{authenticator:?}"),
            format!("{stored:?}"),
            format!("{set:?}"),
        ] {
            assert!(!shown.contains("hunter2"), "{shown}");
            assert!(!shown.contains("plain-code"), "{shown}");
        }
    }
}
