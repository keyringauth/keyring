//! An OpenID Connect provider for the tests, answered by Laravel for Rust's HTTP
//! fake: discovery, its keys and a token endpoint that hands over whichever
//! ID token the test made for the request. Nothing reaches the network.

use std::sync::{Arc, Mutex, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use laravel::http::client::{self, HttpFake, Request};
use laravel_keyring::KeyringConfig;
use laravel_keyring::sso::SsoProvider;
use p256::ecdsa::signature::Signer;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

pub const ISSUER: &str = "https://idp.test";
pub const NAME: &str = "idp";
pub const CLIENT_ID: &str = "keyring-tests";
pub const CLIENT_SECRET: &str = "tests-secret";

/// The provider in Keyring's config, with single sign-on on.
pub fn configure(keyring: &mut KeyringConfig) {
    keyring.features.sso = true;
    keyring.sso.providers.push(SsoProvider::oidc(
        NAME,
        ISSUER,
        CLIENT_ID,
        Some(CLIENT_SECRET.to_owned()),
    ));
}

/// A key the provider signs with.
#[derive(Clone)]
pub enum Key {
    Es256(p256::ecdsa::SigningKey),
    EdDsa(ed25519_dalek::SigningKey),
}

impl Key {
    pub fn es256(seed: u8) -> Self {
        Self::Es256(p256::ecdsa::SigningKey::from_slice(&[seed; 32]).expect("a P-256 key"))
    }

    pub fn ed25519(seed: u8) -> Self {
        Self::EdDsa(ed25519_dalek::SigningKey::from_bytes(&[seed; 32]))
    }

    pub fn algorithm(&self) -> &'static str {
        match self {
            Self::Es256(_) => "ES256",
            Self::EdDsa(_) => "EdDSA",
        }
    }

    /// Its public half, as the key set publishes it.
    pub fn jwk(&self, kid: &str) -> Value {
        match self {
            Self::Es256(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                let point = point.as_bytes();

                json!({
                    "kty": "EC", "crv": "P-256", "kid": kid, "use": "sig", "alg": "ES256",
                    "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                    "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
                })
            }
            Self::EdDsa(key) => json!({
                "kty": "OKP", "crv": "Ed25519", "kid": kid, "use": "sig",
                "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
            }),
        }
    }

    fn sign(&self, message: &[u8]) -> Vec<u8> {
        match self {
            Self::Es256(key) => {
                let signature: p256::ecdsa::Signature = key.sign(message);
                signature.to_bytes().to_vec()
            }
            Self::EdDsa(key) => {
                use ed25519_dalek::Signer as _;

                key.sign(message).to_bytes().to_vec()
            }
        }
    }
}

/// A compact JWS of the claims, with the header given, signed by the key.
pub fn token(key: &Key, header: &Value, claims: &Value) -> String {
    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(header.to_string()),
        URL_SAFE_NO_PAD.encode(claims.to_string())
    );
    let signature = key.sign(signed.as_bytes());

    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
}

/// The provider: what its key set lists, and the ID token its token
/// endpoint gives next. Keep it alive while the test runs.
pub struct Idp {
    pub keys: Arc<Mutex<Vec<Value>>>,
    pub next: Arc<Mutex<Option<String>>>,
    /// How many times the key set was read.
    pub key_reads: Arc<Mutex<u32>>,
    pub http: HttpFake,
}

impl Idp {
    /// The provider, publishing the keys given.
    pub fn serve(keys: Vec<Value>) -> Self {
        Self::serve_with_token_at(keys, &format!("{ISSUER}/token"))
    }

    /// The provider, with discovery naming its token endpoint at `token`.
    pub fn serve_with_token_at(keys: Vec<Value>, token: &str) -> Self {
        let keys = Arc::new(Mutex::new(keys));
        let next: Arc<Mutex<Option<String>>> = Arc::default();
        let key_reads: Arc<Mutex<u32>> = Arc::default();

        let (published, reads) = (keys.clone(), key_reads.clone());
        let given = next.clone();

        let http = client::fake()
            .prevent_stray_requests()
            .with(
                "https://idp.test/.well-known/openid-configuration",
                json!({
                    "issuer": ISSUER,
                    "authorization_endpoint": format!("{ISSUER}/authorize"),
                    "token_endpoint": token,
                    "jwks_uri": format!("{ISSUER}/jwks"),
                    "claims_parameter_supported": true,
                }),
            )
            .with("https://idp.test/jwks", move |_: &Request| {
                *reads.lock().unwrap_or_else(PoisonError::into_inner) += 1;
                json!({ "keys": published.lock().unwrap_or_else(PoisonError::into_inner).clone() })
            })
            .with(token, move |request: &Request| {
                let form: Vec<(String, String)> = url::form_urlencoded::parse(request.body())
                    .into_owned()
                    .collect();
                let field = |name: &str| {
                    form.iter()
                        .find(|(key, _)| key == name)
                        .map(|(_, value)| value.clone())
                };
                let basic = format!(
                    "Basic {}",
                    base64::engine::general_purpose::STANDARD
                        .encode(format!("{CLIENT_ID}:{CLIENT_SECRET}"))
                );

                // The client proves itself, and the PKCE verifier is there.
                if !request.has_header("authorization", &basic)
                    || field("grant_type").as_deref() != Some("authorization_code")
                    || field("code_verifier").is_none_or(|verifier| verifier.len() < 43)
                {
                    return client::response()
                        .status(400)
                        .json(json!({ "error": "invalid_grant" }));
                }

                match given.lock().unwrap_or_else(PoisonError::into_inner).take() {
                    Some(id_token) => client::response().json(json!({
                        "access_token": "access",
                        "token_type": "Bearer",
                        "id_token": id_token,
                    })),
                    None => client::response()
                        .status(400)
                        .json(json!({ "error": "invalid_grant" })),
                }
            });

        Self {
            keys,
            next,
            key_reads,
            http,
        }
    }

    /// Hand over this ID token for the next code.
    pub fn give(&self, id_token: String) {
        *self.next.lock().unwrap_or_else(PoisonError::into_inner) = Some(id_token);
    }

    pub fn publish(&self, keys: Vec<Value>) {
        *self.keys.lock().unwrap_or_else(PoisonError::into_inner) = keys;
    }

    pub fn key_reads(&self) -> u32 {
        *self
            .key_reads
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }
}

/// The claims of an ID token for this sign in, as the provider would make
/// them for `subject`, now on the application's clock.
pub fn claims(nonce: &str, subject: &str) -> Map<String, Value> {
    let now = laravel::now().timestamp().as_second();

    json!({
        "iss": ISSUER,
        "sub": subject,
        "aud": CLIENT_ID,
        "iat": now,
        "exp": now + 300,
        "nonce": nonce,
        "auth_time": now - 30,
        "email": format!("{subject}@idp.test"),
        "email_verified": true,
    })
    .as_object()
    .cloned()
    .unwrap_or_default()
}

/// The state and nonce of the URL an application sent the browser to.
pub fn sent_to(url: &str) -> (String, String) {
    let url = url::Url::parse(url).expect("an authorization URL");
    let query = |name: &str| {
        url.query_pairs()
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
            .unwrap_or_default()
    };

    (query("state"), query("nonce"))
}

/// The callback the provider sends the browser back to, with a code.
pub fn callback(state: &str) -> String {
    format!(
        "/auth/{NAME}/callback?code=the-code&state={state}&iss={}",
        url_encode(ISSUER)
    )
}

fn url_encode(value: &str) -> String {
    url::form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

/// What Keyring names an account at the provider by.
pub fn credential_id(subject: &str) -> String {
    format!(
        "sso:{}",
        hex::encode(Sha256::digest(format!("{ISSUER}\0{subject}").as_bytes()))
    )
}

/// Link an account at the provider to the user, as a link saved by either
/// side is kept.
pub async fn link(user: i64, subject: &str) -> laravel::Result<String> {
    let id = laravel::str::ulid().to_string().to_lowercase();
    let credential = credential_id(subject);
    let meta = json!({ "provider": NAME, "issuer": ISSUER, "subject": subject, "email": null });
    let kind = super::MORPH_CLASS;

    laravel::db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id, meta,
                confirmed_at, created_at, updated_at)
        VALUES ({id}, {kind}, {user}, 'sso', 'Idp', {credential}, {meta},
            '2026-01-01 00:00:00', '2026-01-01 00:00:00', '2026-01-01 00:00:00')"
    )
    .insert()
    .await?;

    Ok(id)
}
