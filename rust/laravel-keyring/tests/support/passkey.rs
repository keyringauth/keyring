//! A software passkey for the tests: a P-256 key pair that answers
//! `navigator.credentials.get()` options with real ES256 signatures, as the
//! PHP package's `VirtualAuthenticator` and the contract suite's
//! `VirtualPasskey` do. It's added to a user's account directly, stored as
//! the PHP package stores a passkey, without an enrollment.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::db;
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::MORPH_CLASS;

pub struct VirtualPasskey {
    key: SigningKey,
    pub credential_id: Vec<u8>,
    /// The count the next answer goes up from.
    pub counter: u32,
    pub user_handle: Option<Vec<u8>>,
    /// Whether it verifies the user, with a PIN or biometric, as it answers.
    pub user_verified: bool,
    /// Where it says the answer comes from: the application's origin.
    pub origin: String,
}

impl VirtualPasskey {
    /// A key nobody has added yet.
    pub fn new() -> Self {
        let key = loop {
            if let Ok(key) = SigningKey::from_slice(&random::<32>()) {
                break key;
            }
        };

        Self {
            key,
            credential_id: random::<32>().to_vec(),
            counter: 0,
            user_handle: None,
            user_verified: true,
            origin: laravel::config().app.url.clone(),
        }
    }

    /// A key whose private half is `secret`, already added somewhere under
    /// this credential ID and user handle.
    pub fn with_key(secret: &[u8; 32], credential_id: &[u8], user_handle: &[u8]) -> Self {
        Self {
            key: SigningKey::from_slice(secret).expect("a P-256 private key"),
            credential_id: credential_id.to_vec(),
            user_handle: Some(user_handle.to_vec()),
            ..Self::new()
        }
    }

    /// Add it to the user's account, as the contract app's passkeys hook
    /// does, and return the authenticator's ID.
    pub async fn add_to(&mut self, user: i64) -> laravel::Result<String> {
        let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
        let handle = laravel_keyring::PasskeyRecord::user_handle(&encrypter, user).await?;
        let point = self.key.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        let (x, y): ([u8; 32], [u8; 32]) = (
            point[1..33].try_into().unwrap(),
            point[33..65].try_into().unwrap(),
        );

        let record = laravel_keyring::PasskeyRecord {
            credential_id: self.credential_id.clone(),
            public_key: laravel_keyring::PasskeyRecord::es256_key(&x, &y),
            user_handle: handle.clone(),
            transports: vec!["internal".to_owned()],
            counter: 0,
            user_verified: true,
            backup_eligible: false,
            backed_up: false,
        };
        self.user_handle = Some(handle);

        store(
            user,
            &URL_SAFE_NO_PAD.encode(&self.credential_id),
            &record.to_json(),
        )
        .await
    }

    /// Answer the options, as `PublicKeyCredential.toJSON()` gives it.
    pub fn assert(&mut self, options: &Value) -> Value {
        let rp_id = options["rpId"]
            .as_str()
            .expect("the options name the relying party");
        let client_data = json!({
            "type": "webauthn.get",
            "challenge": options["challenge"],
            "origin": self.origin,
            "crossOrigin": false,
        })
        .to_string();

        // The relying party's hash, the flags (user present, and verified),
        // then the count.
        self.counter += 1;
        let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
        data.push(0x01 | if self.user_verified { 0x04 } else { 0 });
        data.extend_from_slice(&self.counter.to_be_bytes());

        let mut signed = data.clone();
        signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
        let signature: Signature = self.key.sign(&signed);

        json!({
            "id": URL_SAFE_NO_PAD.encode(&self.credential_id),
            "rawId": URL_SAFE_NO_PAD.encode(&self.credential_id),
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "authenticatorData": URL_SAFE_NO_PAD.encode(&data),
                "signature": URL_SAFE_NO_PAD.encode(signature.to_der().as_bytes()),
                "userHandle": self.user_handle.as_ref().map(|handle| URL_SAFE_NO_PAD.encode(handle)),
            },
            "clientExtensionResults": {},
        })
    }
}

/// A passkey's row, as the PHP package's contract app writes one.
pub async fn store(user: i64, credential_id: &str, record: &str) -> laravel::Result<String> {
    let row = laravel::str::ulid().to_string().to_lowercase();
    let meta = json!({ "user_verified": true, "backup_eligible": false, "backed_up": false });
    let transports = json!(["internal"]);
    let now = laravel::now();

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id, public_key,
                sign_count, aaguid, transports, meta, confirmed_at, created_at, updated_at)
        VALUES ({row}, {MORPH_CLASS}, {user}, 'passkey', 'Passkey', {credential_id}, {record}, 0,
            '00000000-0000-0000-0000-000000000000', {transports}, {meta}, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    Ok(row)
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0_u8; N];
    getrandom::fill(&mut bytes).expect("the system has randomness");
    bytes
}
