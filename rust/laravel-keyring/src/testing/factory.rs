//! Authenticator rows for a user, as the PHP package's
//! `Authenticator::factory()` makes them.

use laravel::db;
use serde_json::{Map, Value, json};

use crate::config::KeyringConfig;
use crate::login::authenticators::Authenticator;
use crate::login::{Factor, Proof};

/// The recovery codes a set made by [`AuthenticatorFactory::recovery_codes`]
/// accepts, as the PHP factory's.
pub const RECOVERY_CODES: [&str; 3] = [
    "aaaa-aaaa-aaaa-aaaa-aaaa-aaaa-aa",
    "bbbb-bbbb-bbbb-bbbb-bbbb-bbbb-bb",
    "cccc-cccc-cccc-cccc-cccc-cccc-cc",
];

/// A row of `keyring_authenticators` to add for a user, as the PHP
/// package's `AuthenticatorFactory`, stored as Keyring stores each factor:
///
/// ```no_run
/// # async fn test(user_id: i64) -> laravel::Result<()> {
/// use laravel_keyring::testing::AuthenticatorFactory;
///
/// let app = AuthenticatorFactory::totp().create_for(user_id).await?;
/// AuthenticatorFactory::security_key(false).default().create_for(user_id).await?;
/// # Ok(())
/// # }
/// ```
///
/// A key made here ([`passkey`](Self::passkey),
/// [`security_key`](Self::security_key)) has no real public key, so it only
/// verifies with [`fake`](super::fake). For real WebAuthn answers, enroll a
/// [`VirtualAuthenticator`](super::VirtualAuthenticator) through the routes,
/// or add one with
/// [`VirtualAuthenticator::add_to`](super::VirtualAuthenticator::add_to).
///
/// One made without [`established`](Self::established) was added just now,
/// so it isn't established: a passkey made that way doesn't make
/// `no_downgrade()` ask for a passkey, and the account's other sign-in
/// methods stay frozen while it's there.
#[derive(Debug, Clone)]
#[must_use]
pub struct AuthenticatorFactory {
    factor: String,
    name: String,
    /// The secret as it's kept once decrypted: a TOTP secret in base32, or
    /// recovery codes' keyed hashes, made as the row is.
    secret: Secret,
    credential_id: Option<String>,
    public_key: Option<String>,
    aaguid: Option<String>,
    attestation: Option<String>,
    transports: Option<Value>,
    meta: Option<Value>,
    is_default: bool,
    established: bool,
    confirmed: bool,
}

#[derive(Debug, Clone)]
enum Secret {
    None,
    Plain(String),
    NewTotp,
    RecoveryCodes(Vec<String>),
}

impl AuthenticatorFactory {
    fn of(factor: &str, name: &str, secret: Secret) -> Self {
        Self {
            factor: factor.to_owned(),
            name: name.to_owned(),
            secret,
            credential_id: None,
            public_key: None,
            aaguid: None,
            attestation: None,
            transports: None,
            meta: None,
            is_default: false,
            established: false,
            confirmed: true,
        }
    }

    /// An authenticator app with a new random secret, digesting with
    /// SHA-1.
    pub fn totp() -> Self {
        Self::of("totp", "Authenticator app", Secret::NewTotp)
    }

    /// An authenticator app with this base32 secret, digesting with SHA-1.
    pub fn totp_with_secret(secret: &str) -> Self {
        Self::of(
            "totp",
            "Authenticator app",
            Secret::Plain(secret.to_owned()),
        )
    }

    /// The digest an authenticator app's codes use: `sha1` (as it starts),
    /// `sha256` or `sha512`.
    pub fn algorithm(mut self, algorithm: &str) -> Self {
        self.meta = Some(json!({ "algorithm": algorithm }));
        self
    }

    /// A set of recovery codes that accepts [`RECOVERY_CODES`].
    pub fn recovery_codes() -> Self {
        Self::recovery_codes_with(&RECOVERY_CODES)
    }

    /// A set of recovery codes that accepts these. Each has to be in
    /// Keyring's form, 26 base32 characters (`a`-`z` and `2`-`7`), with or
    /// without dashes, or in Fortify's, 20 letters and digits: making the
    /// row fails for anything else, as the PHP factory throws an
    /// `InvalidArgumentException`.
    pub fn recovery_codes_with(codes: &[&str]) -> Self {
        Self::of(
            "recovery",
            "Recovery codes",
            Secret::RecoveryCodes(codes.iter().map(|code| (*code).to_owned()).collect()),
        )
    }

    /// Email codes.
    pub fn email_code() -> Self {
        Self::of("email-code", "Email", Secret::None)
    }

    /// A user-verified passkey, synced unless `synced` is false. One that
    /// isn't synced is device bound, and reaches AAL3 when it's
    /// [`attested`](Self::attested) and its factor requires attestation.
    pub fn passkey(synced: bool) -> Self {
        Self::webauthn("passkey", "Passkey", true, synced)
    }

    /// A security key, verifying the user or not.
    pub fn security_key(user_verified: bool) -> Self {
        Self::webauthn("security-key", "Security key", user_verified, false)
    }

    fn webauthn(factor: &str, name: &str, user_verified: bool, synced: bool) -> Self {
        let mut bytes = [0_u8; 32];
        getrandom::fill(&mut bytes).expect("the system has randomness");

        Self {
            credential_id: Some(base64::Engine::encode(
                &base64::engine::general_purpose::URL_SAFE_NO_PAD,
                bytes,
            )),
            public_key: Some("{}".to_owned()),
            transports: Some(json!(["usb"])),
            meta: Some(json!({
                "user_verified": user_verified,
                "backup_eligible": synced,
                "backed_up": synced,
            })),
            ..Self::of(factor, name, Secret::None)
        }
    }

    /// A key whose model was checked against a trusted root when it was
    /// added: its AAGUID, and the attestation's type, such as `basic`.
    pub fn attested(mut self, aaguid: &str, kind: &str) -> Self {
        self.aaguid = Some(aaguid.to_owned());
        self.attestation = Some(kind.to_owned());
        self
    }

    /// An account at an identity provider, linked for single sign-on: the
    /// one with this issuer and subject, under the provider named
    /// `provider` in `sso.providers`. [`sso_default`](Self::sso_default)
    /// is the account a plain
    /// [`FakeIdentityProvider`](super::FakeIdentityProvider) signs in.
    pub fn sso(provider: &str, subject: &str, issuer: &str, email: Option<&str>) -> Self {
        Self {
            credential_id: Some(crate::sso::credential_id(issuer, subject)),
            meta: Some(json!({
                "provider": provider,
                "issuer": issuer,
                "subject": subject,
                "email": email,
            })),
            ..Self::of(
                "sso",
                &email.map_or_else(
                    || "Single sign-on".to_owned(),
                    |email| format!("Single sign-on ({email})"),
                ),
                Secret::None,
            )
        }
    }

    /// The PHP factory's `sso()` with its defaults: provider `fake`,
    /// subject `248289761001` at `https://idp.test`, for
    /// `taylor@example.com`.
    pub fn sso_default() -> Self {
        Self::sso(
            "fake",
            "248289761001",
            "https://idp.test",
            Some("taylor@example.com"),
        )
    }

    /// Its name, in place of the factor's own.
    pub fn named(mut self, name: &str) -> Self {
        name.clone_into(&mut self.name);
        self
    }

    /// Make it the default.
    pub fn default(mut self) -> Self {
        self.is_default = true;
        self
    }

    /// Make it a month old, so it counts as established.
    pub fn established(mut self) -> Self {
        self.established = true;
        self
    }

    /// Not yet confirmed, so it doesn't count.
    pub fn unconfirmed(mut self) -> Self {
        self.confirmed = false;
        self
    }

    /// Add it for the user with this ID, under the config's
    /// `authenticatable_type`, and return it.
    ///
    /// # Errors
    ///
    /// When the row can't be written, or recovery codes aren't in a form
    /// Keyring keeps.
    pub async fn create_for(self, user: i64) -> laravel::Result<TestAuthenticator> {
        let config = laravel::config().section::<KeyringConfig>().clone();
        let kind = config.authenticatable_type.clone();
        let id = laravel::str::ulid().to_string().to_lowercase();
        let now = laravel::now();
        let created = if self.established {
            now.checked_sub(laravel::time::Span::new().months(1))
                .map_err(|error| laravel::Error::msg(error.to_string()))?
        } else {
            now.clone()
        };
        let confirmed = self.confirmed.then(|| created.clone());

        let secret = match &self.secret {
            Secret::None => None,
            Secret::Plain(secret) => Some(secret.clone()),
            Secret::NewTotp => Some(crate::login::totp::new_secret()?),
            Secret::RecoveryCodes(codes) => {
                let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
                Some(
                    crate::login::recovery::secret_for(codes, &encrypter)?.ok_or_else(|| {
                        laravel::Error::msg(
                            "recovery codes are 26 base32 characters (a-z and 2-7), with any \
                             dashes, or 20 letters and digits",
                        )
                    })?,
                )
            }
        };
        let stored = secret
            .as_deref()
            .map(laravel::crypt::encrypt_string)
            .transpose()?;
        let (factor, name, is_default) = (&self.factor, &self.name, self.is_default);
        let (credential_id, public_key, attestation) =
            (&self.credential_id, &self.public_key, &self.attestation);
        // A UUID column on PostgreSQL, text elsewhere: bound as a UUID, as
        // Keyring's own inserts bind it, and the JSON columns as JSON.
        let aaguid: Option<laravel::str::Uuid> = self
            .aaguid
            .as_deref()
            .and_then(|aaguid| laravel::str::Uuid::parse_str(aaguid).ok());
        let (transports, meta) = (&self.transports, &self.meta);

        db::query!(
            "INSERT INTO keyring_authenticators
                (id, authenticatable_type, authenticatable_id, factor, name, secret, credential_id,
                    public_key, sign_count, aaguid, attestation, transports, meta, is_default,
                    confirmed_at, created_at, updated_at)
            VALUES ({id}, {kind}, {user}, {factor}, {name}, {stored}, {credential_id},
                {public_key}, 0, {aaguid}, {attestation}, {transports}, {meta}, {is_default},
                {confirmed}, {created}, {created})"
        )
        .insert()
        .await?;

        TestAuthenticator::find(&id)
            .await?
            .ok_or_else(|| laravel::Error::msg("the authenticator wasn't saved"))
    }
}

/// An authenticator row as a test holds it: its ID, factor and owner, and
/// what verifying it proves, for
/// [`InteractsWithKeyring::verified_with`](super::InteractsWithKeyring::verified_with)
/// and [`totp_code`](super::totp_code).
#[derive(Clone)]
pub struct TestAuthenticator {
    /// The row's ID.
    pub id: String,
    /// Its factor's key, such as `totp`.
    pub factor: String,
    /// The ID of the user it belongs to.
    pub user: i64,
    pub(crate) secret: Option<String>,
    pub(crate) meta: Map<String, Value>,
    pub(crate) proof: Proof,
}

impl std::fmt::Debug for TestAuthenticator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("TestAuthenticator")
            .field("id", &self.id)
            .field("factor", &self.factor)
            .field("user", &self.user)
            .finish_non_exhaustive()
    }
}

impl TestAuthenticator {
    /// The authenticator row with this ID, however it was added: by the
    /// factory, or by enrolling through Keyring's routes.
    ///
    /// # Errors
    ///
    /// When the database can't be read.
    pub async fn find(id: &str) -> laravel::Result<Option<Self>> {
        let Some(row) = db::query!(
            "SELECT id, authenticatable_type, authenticatable_id, factor, name, secret, meta,
                is_default, credential_id, transports, created_at, last_used_at, attestation
            FROM keyring_authenticators WHERE id = {id}"
        )
        .select_one()
        .await?
        else {
            return Ok(None);
        };

        let config = laravel::config().section::<KeyringConfig>().clone();
        let user: i64 = row.try_get("authenticatable_id")?;
        let authenticator = Authenticator::from_row(&row)?;
        let proof = crate::login::keyring::verified(&authenticator, None, &config);

        Ok(Some(Self {
            id: authenticator.id.clone(),
            factor: authenticator.factor.key().to_owned(),
            user,
            secret: authenticator
                .secret
                .clone()
                .filter(|_| authenticator.factor == Factor::Totp),
            meta: authenticator.meta,
            proof,
        }))
    }

    /// The base32 secret of an authenticator app.
    pub fn totp_secret(&self) -> Option<&str> {
        self.secret.as_deref()
    }
}
