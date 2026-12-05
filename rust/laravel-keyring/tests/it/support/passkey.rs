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
    /// Whether it's a synced passkey: eligible for backup, and backed up.
    pub backup_eligible: bool,
    pub backed_up: bool,
    /// Where it says the answer comes from: the application's origin.
    pub origin: String,
    /// What the client data says besides the origin, and what the
    /// authenticator data hashes as the relying party: right unless a test
    /// changes them.
    pub cross_origin: bool,
    pub top_origin: Option<String>,
    pub client_data_type: String,
    pub rp_id: Option<String>,
    pub user_present: bool,
    pub corrupt_signature: bool,
    /// Answers with a count of 0 whatever it has been, as synced passkeys
    /// do.
    pub counter_stays_zero: bool,
    pub credential_type: String,
    pub id: Option<String>,
    /// The public key a registration sends, as COSE, in place of this
    /// key's own P-256 one: an RSA key, say. It can't sign for it.
    pub cose_key: Option<Vec<u8>>,
    /// What the authenticator data has after the public key at
    /// registration, or after the count at sign in, and whether its flags
    /// say it has extensions: nothing and no, unless a test changes them.
    pub after_key: Vec<u8>,
    pub extensions: bool,
    /// What a registration sends in place of its COSE public key and its
    /// attestation object, given each as it would be: each sent as it is
    /// unless a test changes them.
    pub change_key: fn(Vec<u8>) -> Vec<u8>,
    pub change_object: fn(Vec<u8>) -> Vec<u8>,
    /// The `none` statement a registration sends: empty, as it should be,
    /// unless a test fills it.
    pub none_statement: std::collections::BTreeMap<serde_cbor_2::Value, serde_cbor_2::Value>,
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
            backup_eligible: false,
            backed_up: false,
            origin: laravel::config().app.url.clone(),
            cross_origin: false,
            top_origin: None,
            client_data_type: "webauthn.get".to_owned(),
            rp_id: None,
            user_present: true,
            corrupt_signature: false,
            counter_stays_zero: false,
            credential_type: "public-key".to_owned(),
            id: None,
            cose_key: None,
            after_key: Vec::new(),
            extensions: false,
            change_key: |key| key,
            change_object: |object| object,
            none_statement: std::collections::BTreeMap::new(),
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
        self.add_with(user, |_| {}).await
    }

    /// The same, with the record changed before it's stored.
    pub async fn add_with(
        &mut self,
        user: i64,
        change: impl FnOnce(&mut laravel_keyring::PasskeyRecord),
    ) -> laravel::Result<String> {
        let mut record = self.record_for(user).await?;
        change(&mut record);

        store(
            user,
            &URL_SAFE_NO_PAD.encode(&self.credential_id),
            &record.to_json(),
        )
        .await
    }

    /// Its record as the user's, as the PHP package and laravel/passkeys
    /// store it, without adding it anywhere.
    pub async fn record_for(
        &mut self,
        user: i64,
    ) -> laravel::Result<laravel_keyring::PasskeyRecord> {
        let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
        let handle = laravel_keyring::PasskeyRecord::user_handle(
            laravel::config().section::<laravel_keyring::KeyringConfig>(),
            &encrypter,
            user,
        )
        .await?;
        let point = self.key.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        let (x, y): ([u8; 32], [u8; 32]) = (
            point[1..33].try_into().unwrap(),
            point[33..65].try_into().unwrap(),
        );

        self.user_handle = Some(handle.clone());

        Ok(laravel_keyring::PasskeyRecord {
            credential_id: self.credential_id.clone(),
            public_key: laravel_keyring::PasskeyRecord::es256_key(&x, &y),
            user_handle: handle,
            transports: vec!["internal".to_owned()],
            counter: 0,
            user_verified: true,
            backup_eligible: false,
            backed_up: false,
        })
    }

    /// Answer creation options, as `navigator.credentials.create()` and
    /// `PublicKeyCredential.toJSON()` give it, with `none` attestation: the
    /// key it makes is this one. Its user handle becomes the options'.
    pub fn attest(&mut self, options: &Value) -> Value {
        self.attest_as(options, None)
    }

    /// The same, with a `packed` attestation its maker signed: the
    /// statement is signed with the attestation certificate's key, and the
    /// key reports the AAGUID.
    pub fn attest_packed(&mut self, options: &Value, maker: &Maker) -> Value {
        self.attest_as(options, Some(maker))
    }

    fn attest_as(&mut self, options: &Value, maker: Option<&Maker>) -> Value {
        use std::collections::BTreeMap;

        use serde_cbor_2::Value as Cbor;

        let rp_id = self.rp_id.clone().unwrap_or_else(|| {
            options["rp"]["id"]
                .as_str()
                .expect("the options name the relying party")
                .to_owned()
        });
        let client_data = json!({
            "type": "webauthn.create",
            "challenge": options["challenge"],
            "origin": self.origin,
            "crossOrigin": self.cross_origin,
        })
        .to_string();

        let point = self.key.verifying_key().to_sec1_point(false);
        let point = point.as_bytes();
        let (x, y): ([u8; 32], [u8; 32]) = (
            point[1..33].try_into().unwrap(),
            point[33..65].try_into().unwrap(),
        );

        // The relying party's hash, the flags (user present, verified,
        // attested credential data), the count, then the AAGUID, the
        // credential ID and the public key.
        let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
        data.push(
            if self.user_present { 0x01 } else { 0 }
                | if self.user_verified { 0x04 } else { 0 }
                | if self.backup_eligible { 0x08 } else { 0 }
                | if self.backed_up { 0x10 } else { 0 }
                | if self.extensions { 0x80 } else { 0 }
                | 0x40,
        );
        data.extend_from_slice(&self.counter.to_be_bytes());
        data.extend_from_slice(&maker.map_or([0; 16], |maker| maker.aaguid));
        data.extend_from_slice(
            &u16::try_from(self.credential_id.len())
                .unwrap()
                .to_be_bytes(),
        );
        data.extend_from_slice(&self.credential_id);
        data.extend_from_slice(&(self.change_key)(
            self.cose_key
                .clone()
                .unwrap_or_else(|| laravel_keyring::PasskeyRecord::es256_key(&x, &y)),
        ));
        data.extend_from_slice(&self.after_key);

        let mut object = BTreeMap::new();
        match maker {
            None => {
                object.insert(Cbor::Text("fmt".into()), Cbor::Text("none".into()));
                object.insert(
                    Cbor::Text("attStmt".into()),
                    Cbor::Map(self.none_statement.clone()),
                );
            }
            Some(maker) => {
                let u2f = maker.format == "fido-u2f";
                // A U2F statement signs 0x00, the relying party's hash, the
                // client data's, the credential ID and the raw public key;
                // a packed one the authenticator data and the client data's
                // hash.
                let mut signed = Vec::new();
                if u2f {
                    signed.push(0);
                    signed.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
                    signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
                    signed.extend_from_slice(&self.credential_id);
                    signed.push(0x04);
                    signed.extend_from_slice(&x);
                    signed.extend_from_slice(&y);
                } else {
                    signed.extend_from_slice(&data);
                    signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
                }
                let signature: Signature = maker.key.sign(&signed);

                let mut statement = BTreeMap::new();
                if !u2f {
                    statement.insert(Cbor::Text("alg".into()), Cbor::Integer(-7));
                }
                statement.insert(
                    Cbor::Text("sig".into()),
                    Cbor::Bytes(signature.to_der().as_bytes().to_vec()),
                );
                statement.insert(
                    Cbor::Text("x5c".into()),
                    Cbor::Array(vec![Cbor::Bytes(maker.certificate.clone())]),
                );
                object.insert(Cbor::Text("fmt".into()), Cbor::Text(maker.format.into()));
                object.insert(Cbor::Text("attStmt".into()), Cbor::Map(statement));
            }
        }
        object.insert(Cbor::Text("authData".into()), Cbor::Bytes(data));
        let object = (self.change_object)(serde_cbor_2::to_vec(&Cbor::Map(object)).unwrap());

        self.user_handle = options["user"]["id"]
            .as_str()
            .and_then(|handle| URL_SAFE_NO_PAD.decode(handle).ok());

        json!({
            "id": URL_SAFE_NO_PAD.encode(&self.credential_id),
            "rawId": URL_SAFE_NO_PAD.encode(&self.credential_id),
            "type": "public-key",
            "authenticatorAttachment": "platform",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "attestationObject": URL_SAFE_NO_PAD.encode(&object),
                "transports": ["internal", "hybrid"],
            },
            "clientExtensionResults": {},
        })
    }

    /// Answer the options, as `PublicKeyCredential.toJSON()` gives it.
    pub fn assert(&mut self, options: &Value) -> Value {
        let rp_id = self.rp_id.as_deref().unwrap_or_else(|| {
            options["rpId"]
                .as_str()
                .expect("the options name the relying party")
        });
        let mut client_data = json!({
            "type": self.client_data_type,
            "challenge": options["challenge"],
            "origin": self.origin,
            "crossOrigin": self.cross_origin,
        });
        if let Some(top) = &self.top_origin {
            client_data["topOrigin"] = json!(top);
        }
        let client_data = client_data.to_string();

        // The relying party's hash, the flags (user present, and verified),
        // then the count.
        if !self.counter_stays_zero {
            self.counter += 1;
        }
        let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
        data.push(
            if self.user_present { 0x01 } else { 0 }
                | if self.user_verified { 0x04 } else { 0 }
                | if self.backup_eligible { 0x08 } else { 0 }
                | if self.backed_up { 0x10 } else { 0 }
                | if self.extensions { 0x80 } else { 0 },
        );
        data.extend_from_slice(&self.counter.to_be_bytes());
        data.extend_from_slice(&self.after_key);

        let mut signed = data.clone();
        signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
        let signature: Signature = self.key.sign(&signed);
        let mut signature = signature.to_der().as_bytes().to_vec();
        if self.corrupt_signature {
            let last = signature.len() - 1;
            signature[last] ^= 0xff;
        }
        let id = self
            .id
            .clone()
            .unwrap_or_else(|| URL_SAFE_NO_PAD.encode(&self.credential_id));

        json!({
            "id": id,
            "rawId": URL_SAFE_NO_PAD.encode(&self.credential_id),
            "type": self.credential_type,
            "authenticatorAttachment": "platform",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data),
                "authenticatorData": URL_SAFE_NO_PAD.encode(&data),
                "signature": URL_SAFE_NO_PAD.encode(&signature),
                "userHandle": self.user_handle.as_ref().map(|handle| URL_SAFE_NO_PAD.encode(handle)),
            },
            "clientExtensionResults": {},
        })
    }
}

/// An RSA public key as COSE, for RS256: the key type (RSA), the
/// algorithm, the modulus `bits` long and the exponent 65537.
pub fn rs256_key(bits: usize) -> Vec<u8> {
    use std::collections::BTreeMap;

    use serde_cbor_2::Value as Cbor;

    let mut modulus = vec![0xc5; bits / 8];
    modulus[0] = 0xd1;
    *modulus.last_mut().unwrap() = 0x0b;

    let mut key = BTreeMap::new();
    key.insert(Cbor::Integer(1), Cbor::Integer(3));
    key.insert(Cbor::Integer(3), Cbor::Integer(-257));
    key.insert(Cbor::Integer(-1), Cbor::Bytes(modulus));
    key.insert(Cbor::Integer(-2), Cbor::Bytes(vec![0x01, 0x00, 0x01]));

    serde_cbor_2::to_vec(&Cbor::Map(key)).unwrap()
}

/// An ML-DSA public key as COSE: the key type (AKP), the algorithm (-48,
/// -49 or -50), and `pub`, `length` bytes long. Not a key anything can
/// sign for, nor one of the right length unless `length` is that
/// algorithm's.
pub fn ml_dsa_key(algorithm: i128, length: usize) -> Vec<u8> {
    use std::collections::BTreeMap;

    use serde_cbor_2::Value as Cbor;

    let mut key = BTreeMap::new();
    key.insert(Cbor::Integer(1), Cbor::Integer(7));
    key.insert(Cbor::Integer(3), Cbor::Integer(algorithm));
    key.insert(Cbor::Integer(-1), Cbor::Bytes(vec![0x5a; length]));

    serde_cbor_2::to_vec(&Cbor::Map(key)).unwrap()
}

/// Who made a key, as its attestation shows: the attestation certificate
/// and its key, and the model's AAGUID.
pub struct Maker {
    pub key: SigningKey,
    pub certificate: Vec<u8>,
    pub aaguid: [u8; 16],
    /// `packed`, or `fido-u2f` for an older key.
    pub format: &'static str,
}

impl Maker {
    /// The made-up maker in [`super::attestation`].
    pub fn test() -> Self {
        use super::attestation;

        Self {
            key: SigningKey::from_slice(&hex::decode(attestation::LEAF_KEY).unwrap()).unwrap(),
            certificate: base64::engine::general_purpose::STANDARD
                .decode(attestation::LEAF)
                .unwrap(),
            aaguid: *uuid::Uuid::parse_str(attestation::AAGUID)
                .unwrap()
                .as_bytes(),
            format: "packed",
        }
    }

    /// The made-up maker, attesting with another certificate and its key
    /// (base64 DER and hex), such as one signed over SHA-1.
    pub fn with(certificate: &str, key: &str) -> Self {
        Self {
            key: SigningKey::from_slice(&hex::decode(key).unwrap()).unwrap(),
            certificate: base64::engine::general_purpose::STANDARD
                .decode(certificate)
                .unwrap(),
            ..Self::test()
        }
    }

    /// The same maker's older keys, which attest as `fido-u2f` and have no
    /// AAGUID.
    pub fn u2f() -> Self {
        Self {
            aaguid: [0; 16],
            format: "fido-u2f",
            ..Self::test()
        }
    }
}

/// A passkey's record, changed in place, as a newer webauthn-lib or the
/// application might have left it.
pub async fn edit_record(row: &str, change: impl FnOnce(&mut Value)) -> laravel::Result<()> {
    let found = db::query!("SELECT public_key FROM keyring_authenticators WHERE id = {row}")
        .scalar::<String>()
        .await?
        .expect("the passkey's row");
    let mut record: Value = serde_json::from_str(&found)?;
    change(&mut record);
    let record = record.to_string();

    db::query!("UPDATE keyring_authenticators SET public_key = {record} WHERE id = {row}")
        .update()
        .await?;

    Ok(())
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
