//! A software WebAuthn key, as the PHP package's `VirtualAuthenticator`,
//! and a maker of keys that attest, as its `VirtualManufacturer`.

use std::collections::BTreeMap;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::signature::Signer;
use serde_cbor_2::Value as Cbor;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::factory::TestAuthenticator;
use super::x509;
use crate::config::KeyringConfig;
use crate::login::ml_dsa::MlDsa;

/// The algorithm a [`VirtualAuthenticator`] signs with.
#[derive(Clone)]
enum Key {
    Es256(p256::ecdsa::SigningKey),
    EdDsa(ed25519_dalek::SigningKey),
    Rs256(Box<rsa::PrivateKey>),
    /// An ML-DSA parameter set, and the seed its key pair comes from.
    MlDsa(MlDsa, [u8; 32]),
}

impl Key {
    fn es256() -> Self {
        Self::Es256(p256_key())
    }

    /// The COSE number of its algorithm.
    fn identifier(&self) -> i128 {
        match self {
            Self::Es256(_) => -7,
            Self::EdDsa(_) => -8,
            Self::Rs256(_) => -257,
            Self::MlDsa(set, _) => set.cose(),
        }
    }

    fn sign(&self, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Es256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(data);
                signature.to_der().as_bytes().to_vec()
            }
            Self::EdDsa(key) => {
                use ed25519_dalek::Signer as _;

                key.sign(data).to_bytes().to_vec()
            }
            Self::Rs256(key) => {
                use rsa::signature::{SignatureEncoding, Signer as _};

                rsa::pkcs1v15::SigningKey::<Sha256>::new((**key).clone())
                    .sign(data)
                    .to_vec()
            }
            // Pure ML-DSA, with an empty context.
            Self::MlDsa(set, seed) => match set {
                MlDsa::MlDsa44 => ml_dsa_sign::<ml_dsa::MlDsa44>(seed, data),
                MlDsa::MlDsa65 => ml_dsa_sign::<ml_dsa::MlDsa65>(seed, data),
                MlDsa::MlDsa87 => ml_dsa_sign::<ml_dsa::MlDsa87>(seed, data),
            },
        }
    }

    /// Its public half as COSE.
    fn cose(&self) -> Vec<u8> {
        let mut key = BTreeMap::new();

        match self {
            Self::Es256(signing) => {
                let (x, y) = point(signing);
                key.insert(Cbor::Integer(1), Cbor::Integer(2));
                key.insert(Cbor::Integer(3), Cbor::Integer(-7));
                key.insert(Cbor::Integer(-1), Cbor::Integer(1));
                key.insert(Cbor::Integer(-2), Cbor::Bytes(x.to_vec()));
                key.insert(Cbor::Integer(-3), Cbor::Bytes(y.to_vec()));
            }
            Self::EdDsa(signing) => {
                key.insert(Cbor::Integer(1), Cbor::Integer(1));
                key.insert(Cbor::Integer(3), Cbor::Integer(-8));
                key.insert(Cbor::Integer(-1), Cbor::Integer(6));
                key.insert(
                    Cbor::Integer(-2),
                    Cbor::Bytes(signing.verifying_key().to_bytes().to_vec()),
                );
            }
            Self::Rs256(private) => {
                use rsa::traits::PublicKeyParts;

                let public = private.to_public_key();
                key.insert(Cbor::Integer(1), Cbor::Integer(3));
                key.insert(Cbor::Integer(3), Cbor::Integer(-257));
                key.insert(Cbor::Integer(-1), Cbor::Bytes(public.n_bytes().to_vec()));
                key.insert(Cbor::Integer(-2), Cbor::Bytes(public.e_bytes().to_vec()));
            }
            // An AKP key: its public key, FIPS 204 encoded, is `pub` (-1).
            Self::MlDsa(set, seed) => {
                let public = match set {
                    MlDsa::MlDsa44 => ml_dsa_public::<ml_dsa::MlDsa44>(seed),
                    MlDsa::MlDsa65 => ml_dsa_public::<ml_dsa::MlDsa65>(seed),
                    MlDsa::MlDsa87 => ml_dsa_public::<ml_dsa::MlDsa87>(seed),
                };
                key.insert(Cbor::Integer(1), Cbor::Integer(7));
                key.insert(Cbor::Integer(3), Cbor::Integer(set.cose()));
                key.insert(Cbor::Integer(-1), Cbor::Bytes(public));
            }
        }

        serde_cbor_2::to_vec(&Cbor::Map(key)).expect("a COSE key encodes")
    }
}

/// How a [`VirtualAuthenticator`] attests when it's registered.
#[derive(Clone)]
enum Attestation {
    None,
    /// With its own key pair, which says nothing about who made it.
    SelfAttested,
    /// With its maker's certificate for its model, in a format.
    Certified {
        format: AttestationFormat,
        key: p256::ecdsa::SigningKey,
        certificates: Vec<Vec<u8>>,
    },
}

/// The format a key a [`VirtualManufacturer`] made attests in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[non_exhaustive]
pub enum AttestationFormat {
    /// FIDO2 keys': the statement names its algorithm, and the key reports
    /// its model's AAGUID.
    #[default]
    Packed,
    /// Older keys': no AAGUID, and they only ever say someone touched them.
    FidoU2f,
}

impl AttestationFormat {
    fn key(self) -> &'static str {
        match self {
            Self::Packed => "packed",
            Self::FidoU2f => "fido-u2f",
        }
    }
}

/// A software WebAuthn key for tests, as the PHP package's
/// `VirtualAuthenticator`. It answers the options Keyring gives the browser
/// with real, signed responses, so the whole ceremony runs without a
/// browser or a hardware key:
///
/// ```no_run
/// # use laravel::testing::prelude::*;
/// # async fn test<U: laravel::auth::Authenticatable>(app: Application, user: U) {
/// use laravel_keyring::Assurance;
/// use laravel_keyring::testing::{InteractsWithKeyring, VirtualAuthenticator};
///
/// let mut key = VirtualAuthenticator::new();
///
/// // Register it, with the password, as the user's first second factor.
/// let options = app
///     .post("/user/authenticators/passkey")
///     .acting_as(&user)
///     .with_assurance(Assurance::Aal1)
///     .json(json!({ "password": "password" }))
///     .await
///     .json()["enrollment"]["options"]
///     .clone();
/// app.post("/user/authenticators/passkey/confirm")
///     .acting_as(&user)
///     .with_assurance(Assurance::Aal1)
///     .json(json!({ "credential": key.register(&options) }))
///     .await
///     .assert_ok();
/// # }
/// ```
///
/// Options a browser session keeps (the challenge page's, or a sign in
/// with a passkey alone) need that session's cookie on the next request.
///
/// [`origin`](Self::origin) defaults to the first origin Keyring accepts:
/// `webauthn.origins`' first, or `APP_URL`'s.
#[derive(Clone)]
pub struct VirtualAuthenticator {
    /// The credential ID it registers under.
    pub credential_id: Vec<u8>,
    key: Key,
    counter: u32,
    user_handle: Option<Vec<u8>>,
    attestation: Attestation,
    origin: Option<String>,
    user_verification: bool,
    aaguid: [u8; 16],
    synced: bool,
    backed_up: Option<bool>,
    counts: bool,
}

impl std::fmt::Debug for VirtualAuthenticator {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VirtualAuthenticator")
            .field(
                "credential_id",
                &URL_SAFE_NO_PAD.encode(&self.credential_id),
            )
            .field("counter", &self.counter)
            .finish_non_exhaustive()
    }
}

impl Default for VirtualAuthenticator {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualAuthenticator {
    /// A key that signs with P-256 (ES256), verifies its user, isn't
    /// synced and counts its signatures.
    pub fn new() -> Self {
        Self::with(Key::es256())
    }

    /// A key that signs with Ed25519 (EdDSA) instead.
    pub fn eddsa() -> Self {
        Self::with(Key::EdDsa(ed25519_dalek::SigningKey::from_bytes(&random())))
    }

    /// A key that signs with RS256, as Windows Hello does where it has
    /// nothing else, with a modulus `bits` long. Keyring only accepts one
    /// once `webauthn.algorithms` lists RS256, and never one shorter than
    /// 2048 bits.
    ///
    /// # Panics
    ///
    /// When the system has no randomness, or `bits` is under 1024, the
    /// least the `rsa` crate makes.
    pub fn rsa(bits: usize) -> Self {
        let key = rsa::PrivateKey::new(&mut getrandom_sys::SysRng, bits).expect("an RSA key pair");

        Self::with(Key::Rs256(Box::new(key)))
    }

    /// A key that signs with ML-DSA (FIPS 204), the post-quantum
    /// signature, at `level` 44, 65 or 87: ML-DSA-44, ML-DSA-65 or
    /// ML-DSA-87. Keyring only accepts one once `webauthn.algorithms` lists
    /// its algorithm.
    ///
    /// # Panics
    ///
    /// When `level` is none of those.
    #[track_caller]
    pub fn ml_dsa(level: u32) -> Self {
        let set = MlDsa::named(&format!("ML-DSA-{level}"))
            .unwrap_or_else(|| panic!("ML-DSA comes at level 44, 65 or 87, not {level}"));

        Self::with(Key::MlDsa(set, random()))
    }

    fn with(key: Key) -> Self {
        Self {
            credential_id: random::<32>().to_vec(),
            key,
            counter: 0,
            user_handle: None,
            attestation: Attestation::None,
            origin: None,
            user_verification: true,
            aaguid: [0; 16],
            synced: false,
            backed_up: None,
            counts: true,
        }
    }

    /// The origin it claims to be on.
    #[must_use]
    pub fn origin(mut self, origin: &str) -> Self {
        self.origin = Some(origin.to_owned());
        self
    }

    /// Whether it reports that it verified the user: `false` for a basic
    /// security key.
    #[must_use]
    pub fn user_verification(mut self, verifies: bool) -> Self {
        self.user_verification = verifies;
        self
    }

    /// The AAGUID it reports, as raw bytes.
    #[must_use]
    pub fn aaguid(mut self, aaguid: [u8; 16]) -> Self {
        self.aaguid = aaguid;
        self
    }

    /// Whether it reports that it's a passkey that syncs between devices
    /// (eligible for backup, and backed up unless
    /// [`backed_up`](Self::backed_up) says otherwise).
    #[must_use]
    pub fn synced(mut self, synced: bool) -> Self {
        self.synced = synced;
        self
    }

    /// Whether a synced key reports that it has been backed up yet.
    #[must_use]
    pub fn backed_up(mut self, backed_up: bool) -> Self {
        self.backed_up = Some(backed_up);
        self
    }

    /// Whether it counts its signatures. Pass `false` for a synced passkey,
    /// whose counter stays at zero: then only the challenge tells an answer
    /// from the same answer sent again.
    #[must_use]
    pub fn counts(mut self, counts: bool) -> Self {
        self.counts = counts;
        self
    }

    /// Attest registrations as a key this maker made would, in a format.
    /// A `fido-u2f` key has no AAGUID.
    #[must_use]
    pub fn attested_by(mut self, maker: &VirtualManufacturer, format: AttestationFormat) -> Self {
        if format == AttestationFormat::FidoU2f {
            self.aaguid = [0; 16];
        }

        let (key, certificates) = maker.certify(self.aaguid);
        self.attestation = Attestation::Certified {
            format,
            key,
            certificates,
        };
        self
    }

    /// Attest registrations with its own key pair, which says nothing about
    /// who made it.
    #[must_use]
    pub fn self_attested(mut self) -> Self {
        self.attestation = Attestation::SelfAttested;
        self
    }

    /// Answer `navigator.credentials.create()` for these options, as
    /// `PublicKeyCredential.toJSON()` gives the answer. It takes on the
    /// options' user handle.
    ///
    /// # Panics
    ///
    /// When the options have no `rp.id`, `user.id` or `challenge`.
    #[track_caller]
    pub fn register(&mut self, options: &Value) -> Value {
        let rp_id = options["rp"]["id"]
            .as_str()
            .expect("the options name the relying party");
        self.user_handle = Some(
            options["user"]["id"]
                .as_str()
                .and_then(|handle| URL_SAFE_NO_PAD.decode(handle).ok())
                .expect("the options name the user"),
        );

        let client_data = self.client_data("webauthn.create", options, None);
        let data = self.authenticator_data(rp_id, true);
        let client_hash = Sha256::digest(client_data.as_bytes());

        let mut object = BTreeMap::new();
        let format = match &self.attestation {
            Attestation::None => "none",
            Attestation::SelfAttested => "packed",
            Attestation::Certified { format, .. } => format.key(),
        };
        object.insert(Cbor::Text("fmt".into()), Cbor::Text(format.into()));
        object.insert(
            Cbor::Text("attStmt".into()),
            self.statement(rp_id, &data, &client_hash),
        );
        object.insert(Cbor::Text("authData".into()), Cbor::Bytes(data));
        let object = serde_cbor_2::to_vec(&Cbor::Map(object)).expect("an attestation encodes");

        json!({
            "id": URL_SAFE_NO_PAD.encode(&self.credential_id),
            "rawId": URL_SAFE_NO_PAD.encode(&self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
                "attestationObject": URL_SAFE_NO_PAD.encode(&object),
                "transports": ["usb"],
            },
            "clientExtensionResults": {},
        })
    }

    /// Answer `navigator.credentials.get()` for these options.
    ///
    /// # Panics
    ///
    /// When the options have no `rpId` or `challenge`.
    #[track_caller]
    pub fn assert(&mut self, options: &Value) -> Value {
        self.answer(options, None)
    }

    /// Answer from another origin, to test that Keyring refuses it.
    ///
    /// # Panics
    ///
    /// When the options have no `rpId` or `challenge`.
    #[track_caller]
    pub fn assert_from(&mut self, options: &Value, origin: &str) -> Value {
        self.answer(options, Some(origin))
    }

    #[track_caller]
    fn answer(&mut self, options: &Value, origin: Option<&str>) -> Value {
        let rp_id = options["rpId"]
            .as_str()
            .expect("the options name the relying party");
        let client_data = self.client_data("webauthn.get", options, origin);
        let data = self.authenticator_data(rp_id, false);

        let mut signed = data.clone();
        signed.extend_from_slice(&Sha256::digest(client_data.as_bytes()));
        let signature = self.key.sign(&signed);

        json!({
            "id": URL_SAFE_NO_PAD.encode(&self.credential_id),
            "rawId": URL_SAFE_NO_PAD.encode(&self.credential_id),
            "type": "public-key",
            "response": {
                "clientDataJSON": URL_SAFE_NO_PAD.encode(&client_data),
                "authenticatorData": URL_SAFE_NO_PAD.encode(&data),
                "signature": URL_SAFE_NO_PAD.encode(&signature),
                "userHandle": self.user_handle.as_ref().map(|handle| URL_SAFE_NO_PAD.encode(handle)),
            },
            "clientExtensionResults": {},
        })
    }

    /// Pretend the key was cloned: the next answer reuses an old count.
    pub fn rewind_counter(&mut self) -> &mut Self {
        self.counter = self.counter.saturating_sub(2);
        self
    }

    /// Add it to the user's account as a passkey directly, stored as Keyring
    /// stores one added without attestation, without an enrollment, and
    /// return its row. It signs in with [`assert`](Self::assert) from then
    /// on, with the user handle Keyring gave the user.
    ///
    /// # Errors
    ///
    /// When the row can't be written, or the key isn't ES256: Keyring's
    /// record of a passkey added this way only holds a P-256 key.
    pub async fn add_to(&mut self, user: i64) -> laravel::Result<TestAuthenticator> {
        let Key::Es256(signing) = &self.key else {
            return Err(laravel::Error::msg(
                "only an ES256 virtual authenticator can be added directly: register the others",
            ));
        };
        let config = laravel::config().section::<KeyringConfig>().clone();
        let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
        let handle = crate::PasskeyRecord::user_handle(&config, &encrypter, user).await?;
        let (x, y) = point(signing);
        let synced = self.synced;
        let backed_up = synced && self.backed_up.unwrap_or(true);
        let record = crate::PasskeyRecord {
            credential_id: self.credential_id.clone(),
            public_key: crate::PasskeyRecord::es256_key(&x, &y),
            user_handle: handle.clone(),
            transports: vec!["usb".to_owned()],
            counter: self.counter,
            user_verified: self.user_verification,
            backup_eligible: synced,
            backed_up,
        }
        .to_json();
        self.user_handle = Some(handle);

        let id = laravel::str::ulid().to_string().to_lowercase();
        let kind = &config.authenticatable_type;
        let credential = URL_SAFE_NO_PAD.encode(&self.credential_id);
        let meta = json!({
            "user_verified": self.user_verification,
            "backup_eligible": synced,
            "backed_up": backed_up,
        });
        let transports = json!(["usb"]);
        let counter = i64::from(self.counter);
        let now = laravel::now();

        laravel::db::query!(
            "INSERT INTO keyring_authenticators
                (id, authenticatable_type, authenticatable_id, factor, name, credential_id, public_key,
                    sign_count, aaguid, transports, meta, confirmed_at, created_at, updated_at)
            VALUES ({id}, {kind}, {user}, 'passkey', 'Passkey', {credential}, {record}, {counter},
                '00000000-0000-0000-0000-000000000000', {transports}, {meta}, {now}, {now}, {now})"
        )
        .insert()
        .await?;

        TestAuthenticator::find(&id)
            .await?
            .ok_or_else(|| laravel::Error::msg("the passkey wasn't saved"))
    }

    fn client_data(&self, kind: &str, options: &Value, origin: Option<&str>) -> String {
        let origin = origin
            .map(str::to_owned)
            .or_else(|| self.origin.clone())
            .unwrap_or_else(default_origin);

        json!({
            "type": kind,
            "challenge": options["challenge"]
                .as_str()
                .expect("the options have a challenge"),
            "origin": origin,
            "crossOrigin": false,
        })
        .to_string()
    }

    /// The relying party's hash, the flags, the count, and when it's
    /// registering, the AAGUID, credential ID and public key.
    fn authenticator_data(&mut self, rp_id: &str, attested: bool) -> Vec<u8> {
        let flags = 0x01
            | if self.user_verification { 0x04 } else { 0 }
            | if self.synced { 0x08 } else { 0 }
            | if self.synced && self.backed_up.unwrap_or(true) {
                0x10
            } else {
                0
            }
            | if attested { 0x40 } else { 0 };

        if self.counts {
            self.counter += 1;
        }

        let mut data = Sha256::digest(rp_id.as_bytes()).to_vec();
        data.push(flags);
        data.extend_from_slice(&(if self.counts { self.counter } else { 0 }).to_be_bytes());

        if attested {
            data.extend_from_slice(&self.aaguid);
            data.extend_from_slice(
                &u16::try_from(self.credential_id.len())
                    .expect("a credential ID fits")
                    .to_be_bytes(),
            );
            data.extend_from_slice(&self.credential_id);
            data.extend_from_slice(&self.key.cose());
        }

        data
    }

    /// What vouches for the new credential: nothing, the key itself, or its
    /// maker's certificate.
    fn statement(&self, rp_id: &str, data: &[u8], client_hash: &[u8]) -> Cbor {
        let mut statement = BTreeMap::new();
        let signed = [data, client_hash].concat();

        match &self.attestation {
            Attestation::None => {}
            Attestation::SelfAttested => {
                statement.insert(
                    Cbor::Text("alg".into()),
                    Cbor::Integer(self.key.identifier()),
                );
                statement.insert(
                    Cbor::Text("sig".into()),
                    Cbor::Bytes(self.key.sign(&signed)),
                );
            }
            Attestation::Certified {
                format,
                key,
                certificates,
            } => {
                let signature: p256::ecdsa::Signature = match format {
                    AttestationFormat::Packed => {
                        statement.insert(Cbor::Text("alg".into()), Cbor::Integer(-7));
                        key.sign(&signed)
                    }
                    AttestationFormat::FidoU2f => {
                        let Key::Es256(signing) = &self.key else {
                            panic!("a fido-u2f key signs with P-256");
                        };
                        let (x, y) = point(signing);
                        let mut u2f = vec![0];
                        u2f.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
                        u2f.extend_from_slice(client_hash);
                        u2f.extend_from_slice(&self.credential_id);
                        u2f.push(0x04);
                        u2f.extend_from_slice(&x);
                        u2f.extend_from_slice(&y);
                        key.sign(&u2f)
                    }
                };
                statement.insert(
                    Cbor::Text("sig".into()),
                    Cbor::Bytes(signature.to_der().as_bytes().to_vec()),
                );
                statement.insert(
                    Cbor::Text("x5c".into()),
                    Cbor::Array(certificates.iter().cloned().map(Cbor::Bytes).collect()),
                );
            }
        }

        Cbor::Map(statement)
    }
}

/// A maker of security keys for tests, as the PHP package's
/// `VirtualManufacturer`: a throwaway root certificate, and keys whose
/// attestation chains to it, so a factor that requires attestation can be
/// exercised without hardware. Trust its [`root`](Self::root) in
/// `webauthn.attestation_roots`, and its keys attest the way hardware does:
///
/// ```no_run
/// use laravel_keyring::testing::{AttestationFormat, VirtualManufacturer};
///
/// let maker = VirtualManufacturer::new();
/// // config.webauthn.attestation_roots = vec![maker.root.clone()];
///
/// let key = maker.key("2fc0579f-8113-47ea-b116-bb5a8db9202a", AttestationFormat::Packed, None);
/// ```
///
/// Make it before the application, since the root goes in its config. To
/// check that the application turns keys away, use a key from a second
/// maker it doesn't trust, or [`VirtualAuthenticator::self_attested`].
#[derive(Clone)]
pub struct VirtualManufacturer {
    /// The root certificate to trust, PEM encoded.
    pub root: String,
    /// The key that signs each model's certificate.
    key: p256::ecdsa::SigningKey,
    /// What comes between a model's certificate and the root, DER encoded.
    intermediates: Vec<Vec<u8>>,
    days: u32,
}

impl std::fmt::Debug for VirtualManufacturer {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("VirtualManufacturer")
            .field("root", &self.root)
            .finish_non_exhaustive()
    }
}

impl Default for VirtualManufacturer {
    fn default() -> Self {
        Self::new()
    }
}

impl VirtualManufacturer {
    /// A maker whose root signs its models' certificates itself, which last
    /// ten years.
    pub fn new() -> Self {
        Self::with(false, 3650)
    }

    /// A maker whose models' certificates are signed by an intermediate
    /// certificate rather than the root, or that last `days`.
    pub fn with(intermediate: bool, days: u32) -> Self {
        let key = p256_key();
        let root = x509::Certificate {
            name: "Virtual Root",
            key: key.verifying_key(),
            issuer: None,
            signer: &key,
            authority: true,
            path_length: None,
            aaguid: None,
            days,
        }
        .der();
        let pem = x509::pem(&root);

        if !intermediate {
            return Self {
                root: pem,
                key,
                intermediates: Vec::new(),
                days,
            };
        }

        let middle = p256_key();
        let certificate = x509::Certificate {
            name: "Virtual Intermediate",
            key: middle.verifying_key(),
            issuer: Some("Virtual Root"),
            signer: &key,
            authority: true,
            path_length: Some(0),
            aaguid: None,
            days,
        }
        .der();

        Self {
            root: pem,
            key: middle,
            intermediates: vec![certificate],
            days,
        }
    }

    /// One of its keys, of the model with this AAGUID, attesting in this
    /// format. It verifies its user unless `user_verification` says
    /// otherwise, except as `fido-u2f`: those keys only ever say that
    /// someone touched them.
    ///
    /// # Panics
    ///
    /// When the AAGUID isn't a UUID.
    #[track_caller]
    pub fn key(
        &self,
        aaguid: &str,
        format: AttestationFormat,
        user_verification: Option<bool>,
    ) -> VirtualAuthenticator {
        let aaguid = *uuid::Uuid::parse_str(aaguid)
            .expect("an AAGUID is a UUID")
            .as_bytes();

        VirtualAuthenticator::new()
            .user_verification(user_verification.unwrap_or(format != AttestationFormat::FidoU2f))
            .aaguid(aaguid)
            .attested_by(self, format)
    }

    /// An attestation certificate for a model, given as the raw bytes of
    /// its AAGUID: the key that signs with it, and the certificates a key
    /// sends, DER encoded, its own first.
    pub fn certify(&self, aaguid: [u8; 16]) -> (p256::ecdsa::SigningKey, Vec<Vec<u8>>) {
        let key = p256_key();
        let issuer = if self.intermediates.is_empty() {
            "Virtual Root"
        } else {
            "Virtual Intermediate"
        };
        let certificate = x509::Certificate {
            name: "Virtual Key",
            key: key.verifying_key(),
            issuer: Some(issuer),
            signer: &self.key,
            authority: false,
            path_length: None,
            // A model with an AAGUID names it in the certificate too.
            aaguid: (aaguid != [0; 16]).then_some(aaguid),
            days: self.days,
        }
        .der();

        let mut certificates = vec![certificate];
        certificates.extend(self.intermediates.iter().cloned());

        (key, certificates)
    }
}

/// The first origin Keyring accepts: `webauthn.origins`' first, or
/// `APP_URL`'s.
fn default_origin() -> String {
    let config = laravel::config().section::<KeyringConfig>().clone();
    let listed = config
        .webauthn
        .origins
        .first()
        .cloned()
        .unwrap_or_else(|| laravel::config().app.url.clone());

    url::Url::parse(&listed)
        .map(|url| url.origin().ascii_serialization())
        .unwrap_or(listed)
}

/// An ML-DSA signature, pure and with an empty context, by the key pair
/// from `seed`.
fn ml_dsa_sign<P: ml_dsa::MlDsaParams>(seed: &[u8; 32], data: &[u8]) -> Vec<u8> {
    use ml_dsa::Signer as _;

    ml_dsa::SigningKey::<P>::from_seed(&(*seed).into())
        .sign(data)
        .encode()
        .to_vec()
}

/// The FIPS 204 encoded public key of the ML-DSA key pair from `seed`.
fn ml_dsa_public<P: ml_dsa::MlDsaParams>(seed: &[u8; 32]) -> Vec<u8> {
    use ml_dsa::{KeyExport as _, Keypair as _};

    ml_dsa::SigningKey::<P>::from_seed(&(*seed).into())
        .verifying_key()
        .to_bytes()
        .to_vec()
}

/// A P-256 key pair.
fn p256_key() -> p256::ecdsa::SigningKey {
    loop {
        if let Ok(key) = p256::ecdsa::SigningKey::from_slice(&random::<32>()) {
            return key;
        }
    }
}

/// A P-256 public key's coordinates.
fn point(key: &p256::ecdsa::SigningKey) -> ([u8; 32], [u8; 32]) {
    let point = key.verifying_key().to_sec1_point(false);
    let point = point.as_bytes();

    (
        point[1..33].try_into().expect("an x coordinate"),
        point[33..65].try_into().expect("a y coordinate"),
    )
}

fn random<const N: usize>() -> [u8; N] {
    let mut bytes = [0_u8; N];
    getrandom::fill(&mut bytes).expect("the system has randomness");
    bytes
}
