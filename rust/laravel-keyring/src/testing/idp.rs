//! An identity provider for tests, as the PHP package's
//! `FakeIdentityProvider`.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use laravel::http::client::{self, FakeResponse, HttpFake, Request};
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};

use crate::sso::SsoProvider;

const GOOGLE_ISSUER: &str = "https://accounts.google.com";
const MICROSOFT_AUTHORITY: &str = "https://login.microsoftonline.com";
const MICROSOFT_CONSUMERS: &str = "9188040d-6c67-4c5b-b112-36a304b66dad";
const MICROSOFT_TENANT: &str = "72f988bf-86f1-41af-91ab-2d7cd011db47";
const GITHUB_ISSUER: &str = "https://github.com";
const GITHUB_API: &str = "https://api.github.com";
const APPLE_ISSUER: &str = "https://appleid.apple.com";

/// Which provider a [`FakeIdentityProvider`] stands in for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Driver {
    Oidc,
    Google,
    Microsoft,
    GitHub,
    Apple,
}

/// What a [`FakeIdentityProvider`]'s keys sign ID tokens with.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SigningAlgorithm {
    /// P-256.
    #[default]
    Es256,
    /// RSA, PKCS #1 v1.5.
    Rs256,
    /// RSA, PSS.
    Ps256,
    /// Ed25519.
    EdDsa,
}

impl SigningAlgorithm {
    fn name(self) -> &'static str {
        match self {
            Self::Es256 => "ES256",
            Self::Rs256 => "RS256",
            Self::Ps256 => "PS256",
            Self::EdDsa => "EdDSA",
        }
    }
}

#[derive(Clone)]
enum Key {
    Es256(p256::ecdsa::SigningKey),
    Rsa(Box<rsa::PrivateKey>),
    EdDsa(ed25519_dalek::SigningKey),
}

impl Key {
    fn new(algorithm: SigningAlgorithm) -> Self {
        let mut seed = [0_u8; 32];

        match algorithm {
            SigningAlgorithm::Es256 => loop {
                getrandom::fill(&mut seed).expect("the system has randomness");

                if let Ok(key) = p256::ecdsa::SigningKey::from_slice(&seed) {
                    break Self::Es256(key);
                }
            },
            SigningAlgorithm::Rs256 | SigningAlgorithm::Ps256 => Self::Rsa(Box::new(
                rsa::PrivateKey::new(&mut getrandom_sys::SysRng, 2048).expect("an RSA key pair"),
            )),
            SigningAlgorithm::EdDsa => {
                getrandom::fill(&mut seed).expect("the system has randomness");
                Self::EdDsa(ed25519_dalek::SigningKey::from_bytes(&seed))
            }
        }
    }

    fn sign(&self, algorithm: SigningAlgorithm, data: &[u8]) -> Vec<u8> {
        match self {
            Self::Es256(key) => {
                use p256::ecdsa::signature::Signer;

                let signature: p256::ecdsa::Signature = key.sign(data);
                signature.to_bytes().to_vec()
            }
            Self::Rsa(key) if algorithm == SigningAlgorithm::Ps256 => {
                use rsa::signature::{RandomizedSigner, SignatureEncoding};

                rsa::pss::SigningKey::<Sha256>::new((**key).clone())
                    .try_sign_with_rng(&mut getrandom_sys::SysRng, data)
                    .expect("a PSS signature")
                    .to_vec()
            }
            Self::Rsa(key) => {
                use rsa::signature::{SignatureEncoding, Signer};

                rsa::pkcs1v15::SigningKey::<Sha256>::new((**key).clone())
                    .sign(data)
                    .to_vec()
            }
            Self::EdDsa(key) => {
                use ed25519_dalek::Signer;

                key.sign(data).to_bytes().to_vec()
            }
        }
    }

    /// Its public half as a JWK's key members.
    fn jwk(&self) -> Map<String, Value> {
        let value = match self {
            Self::Es256(key) => {
                let point = key.verifying_key().to_sec1_point(false);
                let point = point.as_bytes();

                json!({
                    "kty": "EC",
                    "crv": "P-256",
                    "x": URL_SAFE_NO_PAD.encode(&point[1..33]),
                    "y": URL_SAFE_NO_PAD.encode(&point[33..65]),
                })
            }
            Self::Rsa(key) => {
                use rsa::traits::PublicKeyParts;

                let public = key.to_public_key();
                json!({
                    "kty": "RSA",
                    "n": URL_SAFE_NO_PAD.encode(public.n_bytes()),
                    "e": URL_SAFE_NO_PAD.encode(public.e_bytes()),
                })
            }
            Self::EdDsa(key) => json!({
                "kty": "OKP",
                "crv": "Ed25519",
                "x": URL_SAFE_NO_PAD.encode(key.verifying_key().to_bytes()),
            }),
        };

        value.as_object().cloned().unwrap_or_default()
    }

    /// What a verifier that confuses algorithms would take for an HMAC
    /// secret: the P-256 key as PEM, and the others' public bytes.
    fn public_secret(&self) -> Vec<u8> {
        match self {
            Self::Es256(key) => super::x509::public_key_pem(key.verifying_key()).into_bytes(),
            Self::Rsa(key) => {
                use rsa::traits::PublicKeyParts;

                key.to_public_key().n_bytes().to_vec()
            }
            Self::EdDsa(key) => key.verifying_key().to_bytes().to_vec(),
        }
    }
}

/// How the next ID tokens are signed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signing {
    Key,
    None,
    Secret,
    Unpublished,
}

/// A code handed out and not yet swapped for tokens.
#[derive(Debug, Clone)]
struct Grant {
    client_id: String,
    redirect_uri: String,
    challenge: Option<String>,
    nonce: Option<String>,
    scope: String,
    auth_time: Option<i64>,
}

struct State {
    issuer: String,
    driver: Driver,
    algorithm: SigningAlgorithm,
    tenant_id: String,
    user: Map<String, Value>,
    emails: Vec<Value>,
    keys: Vec<(String, Key)>,
    published: Vec<String>,
    authenticated_at: Option<i64>,
    ignores_reauthentication: bool,
    sends_auth_time_claim: bool,
    codes: HashMap<String, Grant>,
    access_tokens: Vec<String>,
    claims: Map<String, Value>,
    header: Map<String, Value>,
    discovery: Map<String, Value>,
    signing: Signing,
    sends_issuer: bool,
    auth_methods: Vec<String>,
    key_issuer: Option<String>,
    exchange_failure: Option<(u16, String)>,
    down: bool,
    discovery_fetches: u32,
    key_fetches: u32,
    /// The fake Apple's Sign in with Apple key, which the application
    /// signs its client secrets with.
    apple_key: Option<p256::ecdsa::SigningKey>,
    /// The fake Apple's subjects that have signed in with the app before,
    /// so aren't sent their name again.
    authorized: Vec<String>,
    /// The name the fake Apple posts on a user's first sign in.
    apple_name: (String, String),
    /// What the fake Apple posts as `user` in place of the name and
    /// address, from [`posts_user`](FakeIdentityProvider::posts_user).
    posted_user: Option<String>,
    /// The refresh tokens the fake Apple handed out, and those it was asked
    /// to revoke, in order.
    refresh_tokens: Vec<String>,
    revoked: Vec<String>,
    /// The status its revocation endpoint answers with, from
    /// [`fail_revocation`](FakeIdentityProvider::fail_revocation).
    revocation_failure: Option<u16>,
}

/// An identity provider for tests, as the PHP package's
/// `FakeIdentityProvider`: Google, Microsoft, GitHub or any OpenID Connect
/// provider, answering Keyring's requests through Laravel for Rust's HTTP
/// client fake as the real one would (discovery, signing keys, the token
/// endpoint and, for GitHub, its user API), with ID tokens really signed by
/// keys it makes, so every check Keyring runs on them runs in the test.
///
/// Laravel for Rust's config is fixed once the application is built, so the
/// provider goes in `sso.providers` as the application is configured, with
/// [`provider`](Self::provider), where the PHP package's `register()` adds
/// it afterwards. [`serve`](Self::serve) then answers its requests, for as
/// long as the fake lives or until [`stop`](Self::stop):
///
/// ```no_run
/// # use laravel::testing::prelude::*;
/// # async fn test(app: Application) {
/// use laravel_keyring::testing::FakeIdentityProvider;
///
/// // As the application is configured:
/// // config.sso.providers.push(FakeIdentityProvider::google().provider("google"));
///
/// let google = FakeIdentityProvider::google();
/// google.serve();
///
/// let url = app.get("/auth/google/redirect").header("accept", "application/json").await.json()
///     ["url"].as_str().unwrap().to_owned();
/// let callback = google.sign_in(json!({ "sub": "42" })).approve(&url);
/// # }
/// ```
///
/// [`approve`](Self::approve) checks the authorization URL the way the
/// provider would (its client ID, a PKCE S256 challenge, a state, and a
/// nonce for OpenID Connect) and gives back the callback URL. The token
/// endpoint only swaps the code for tokens once, with the right verifier,
/// redirect URI and client credentials.
///
/// Its ID tokens say when the user signed in there (`auth_time`): the
/// first time they're approved, and again whenever a request asks for a new
/// sign in (`prompt=login`, or a `max_age` they're past). In between it
/// lets them straight through on that session, as a provider does.
/// [`signed_in_at`](Self::signed_in_at) gives them a session from earlier,
/// [`ignoring_reauthentication`](Self::ignoring_reauthentication) keeps
/// using it when asked not to, and `with_claims(json!({ "auth_time": null
/// }))` leaves it out. As Google does, the fake Google only sends
/// `auth_time` when the `claims` parameter asks for it; as Microsoft does,
/// the fake Microsoft only sends it with the optional claim:
/// [`with_auth_time_claim`](Self::with_auth_time_claim).
///
/// The fake Apple ([`apple`](Self::apple)) is Apple's own way:
/// [`approve`](Self::approve) gives back the callback URL with what Apple
/// would post to it in the query string, for the test to post, with the
/// user's name (`user`) only the first time a user is approved. It takes
/// no PKCE, never sends `auth_time`, sends `email_verified` as a string,
/// and its token endpoint only takes a client secret signed with
/// [`private_key`](Self::private_key) for [`TEAM_ID`](Self::TEAM_ID) and
/// [`KEY_ID`](Self::KEY_ID).
///
/// To test what Keyring refuses, change what the next tokens are:
/// [`with_claims`](Self::with_claims), [`expired`](Self::expired),
/// [`unsigned`](Self::unsigned),
/// [`signed_with_public_key_as_secret`](Self::signed_with_public_key_as_secret),
/// [`signed_with_unpublished_key`](Self::signed_with_unpublished_key), or
/// [`rotate_keys`](Self::rotate_keys) to sign with a key Keyring hasn't
/// cached yet.
///
/// Laravel for Rust answers a request with its most recent HTTP fake alone, so
/// one served provider answers for the application at a time, and a fake of
/// the test's own made after it takes its place: give the test's own
/// patterns to [`serve_with`](Self::serve_with) instead.
#[derive(Clone)]
pub struct FakeIdentityProvider {
    state: Arc<Mutex<State>>,
    http: Arc<Mutex<Option<HttpFake>>>,
}

impl std::fmt::Debug for FakeIdentityProvider {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let state = self.lock();

        formatter
            .debug_struct("FakeIdentityProvider")
            .field("issuer", &state.issuer)
            .field("driver", &state.driver)
            .finish_non_exhaustive()
    }
}

impl Default for FakeIdentityProvider {
    fn default() -> Self {
        Self::oidc("https://idp.test", SigningAlgorithm::Es256)
    }
}

impl FakeIdentityProvider {
    /// The client ID it knows Keyring's client by.
    pub const CLIENT_ID: &str = "keyring-test-client";
    /// The client's secret.
    pub const CLIENT_SECRET: &str = "keyring-test-secret";
    /// The fake Apple's team ID, which its client secrets name.
    pub const TEAM_ID: &str = "KEYRINGTM1";
    /// The fake Apple's key ID, which its client secrets name.
    pub const KEY_ID: &str = "KEYRINGKY1";

    fn new(issuer: &str, driver: Driver, algorithm: SigningAlgorithm, tenant_id: &str) -> Self {
        let user = match driver {
            Driver::GitHub => {
                json!({ "id": 583_231, "login": "taylor", "name": "Taylor Otwell", "email": null })
            }
            Driver::Apple => json!({
                "sub": "001234.8f2b1c9e0d7a4b6c.0921",
                "email": "taylor@example.com",
                "email_verified": "true",
            }),
            _ => json!({
                "sub": "248289761001",
                "email": "taylor@example.com",
                "email_verified": true,
                "name": "Taylor Otwell",
            }),
        };
        let apple_key =
            (driver == Driver::Apple).then(|| match Key::new(SigningAlgorithm::Es256) {
                Key::Es256(key) => key,
                _ => unreachable!("an ES256 key is a P-256 one"),
            });

        let provider = Self {
            state: Arc::new(Mutex::new(State {
                issuer: issuer.to_owned(),
                driver,
                algorithm,
                tenant_id: tenant_id.to_owned(),
                user: user.as_object().cloned().unwrap_or_default(),
                emails: vec![json!({
                    "email": "taylor@example.com",
                    "primary": true,
                    "verified": true,
                    "visibility": "private",
                })],
                keys: Vec::new(),
                published: Vec::new(),
                authenticated_at: None,
                ignores_reauthentication: false,
                sends_auth_time_claim: false,
                codes: HashMap::new(),
                access_tokens: Vec::new(),
                claims: Map::new(),
                header: Map::new(),
                discovery: Map::new(),
                signing: Signing::Key,
                sends_issuer: false,
                auth_methods: if driver == Driver::Apple {
                    vec!["client_secret_post".to_owned()]
                } else {
                    vec![
                        "client_secret_basic".to_owned(),
                        "client_secret_post".to_owned(),
                    ]
                },
                key_issuer: (driver == Driver::Microsoft)
                    .then(|| format!("{MICROSOFT_AUTHORITY}/{{tenantid}}/v2.0")),
                exchange_failure: None,
                down: false,
                discovery_fetches: 0,
                key_fetches: 0,
                apple_key,
                authorized: Vec::new(),
                apple_name: ("Taylor".to_owned(), "Otwell".to_owned()),
                posted_user: None,
                refresh_tokens: Vec::new(),
                revoked: Vec::new(),
                revocation_failure: None,
            })),
            http: Arc::default(),
        };
        provider.rotate_keys(false);

        provider
    }

    /// Any OpenID Connect provider, at this issuer, signing with this
    /// algorithm. [`Default`] is one at `https://idp.test` signing with
    /// ES256.
    pub fn oidc(issuer: &str, algorithm: SigningAlgorithm) -> Self {
        Self::new(issuer, Driver::Oidc, algorithm, MICROSOFT_TENANT)
    }

    /// Google, signing with RS256.
    pub fn google() -> Self {
        Self::new(
            GOOGLE_ISSUER,
            Driver::Google,
            SigningAlgorithm::Rs256,
            MICROSOFT_TENANT,
        )
    }

    /// Microsoft for one tenant (`common`, `organizations`, `consumers`, a
    /// tenant ID or a domain). Its users are in `tenant_id`, which a tenant
    /// ID given as `tenant` is, and `consumers`' own.
    pub fn microsoft(tenant: &str, tenant_id: Option<&str>) -> Self {
        let tenant_id = if tenant == "consumers" {
            MICROSOFT_CONSUMERS.to_owned()
        } else if uuid::Uuid::parse_str(tenant).is_ok() {
            tenant.to_owned()
        } else {
            tenant_id.unwrap_or(MICROSOFT_TENANT).to_owned()
        };

        Self::new(
            &format!("{MICROSOFT_AUTHORITY}/{tenant}/v2.0"),
            Driver::Microsoft,
            SigningAlgorithm::Rs256,
            &tenant_id,
        )
    }

    /// GitHub, whose OAuth gives no ID token: its user API says who signed
    /// in.
    pub fn github() -> Self {
        Self::new(
            GITHUB_ISSUER,
            Driver::GitHub,
            SigningAlgorithm::Es256,
            MICROSOFT_TENANT,
        )
    }

    /// Sign in with Apple, at `https://appleid.apple.com`, signing its ID
    /// tokens with RS256, as Apple does.
    pub fn apple() -> Self {
        Self::new(
            APPLE_ISSUER,
            Driver::Apple,
            SigningAlgorithm::Rs256,
            MICROSOFT_TENANT,
        )
    }

    /// The fake Apple's Sign in with Apple key, as the `.p8` file holds it:
    /// PKCS #8 in PEM.
    ///
    /// # Panics
    ///
    /// For any provider but the fake Apple.
    pub fn private_key(&self) -> String {
        use p256::pkcs8::EncodePrivateKey;

        self.lock()
            .apple_key
            .as_ref()
            .expect("only the fake Apple has a Sign in with Apple key")
            .to_pkcs8_pem(p256::pkcs8::LineEnding::LF)
            .expect("a P-256 key in PEM")
            .to_string()
    }

    /// The name the fake Apple posts on a user's first sign in with the
    /// app.
    pub fn named(&self, first_name: &str, last_name: &str) -> &Self {
        self.lock().apple_name = (first_name.to_owned(), last_name.to_owned());
        self
    }

    /// Post exactly this as `user` on a user's first sign in with the app,
    /// in place of the JSON Apple would make.
    pub fn posts_user(&self, user: &str) -> &Self {
        self.lock().posted_user = Some(user.to_owned());
        self
    }

    /// The refresh tokens the fake Apple handed out, oldest first.
    pub fn refresh_tokens(&self) -> Vec<String> {
        self.lock().refresh_tokens.clone()
    }

    /// The refresh tokens the fake Apple was asked to revoke, in order.
    pub fn revoked(&self) -> Vec<String> {
        self.lock().revoked.clone()
    }

    /// Have the fake Apple's revocation endpoint answer with this status,
    /// or, given `None`, revoke again.
    pub fn fail_revocation(&self, status: Option<u16>) -> &Self {
        self.lock().revocation_failure = status;
        self
    }

    /// A server-to-server notification from the fake Apple, as the body it
    /// posts (`{"payload": "<JWT>"}`): signed as its ID tokens are, for the
    /// client, issued now, with the event of this type for the user who
    /// signs in next. `event` adds to the event or replaces part of it, and
    /// `claims` the JWT's claims (`null` leaves one out).
    pub fn notification(&self, kind: &str, event: Value, claims: Value) -> Value {
        let mut state = self.lock();
        let now = crate::login::unix_now();

        let mut events = json!({
            "type": kind,
            "sub": state.user.get("sub").cloned().unwrap_or(Value::Null),
            "event_time": now * 1000,
        })
        .as_object()
        .cloned()
        .unwrap_or_default();
        if let Value::Object(event) = event {
            events.extend(event);
        }
        events.retain(|_, value| !value.is_null());

        let mut jwt = json!({
            "iss": token_issuer(&state),
            "aud": Self::CLIENT_ID,
            "iat": now,
            "jti": laravel::str::random(22),
            "events": Value::Object(events).to_string(),
        })
        .as_object()
        .cloned()
        .unwrap_or_default();
        if let Value::Object(claims) = claims {
            jwt.extend(claims);
        }

        let kept = std::mem::take(&mut state.claims);
        let payload = id_token(&state, &jwt);
        state.claims = kept;

        json!({ "payload": payload })
    }

    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Its entry for `sso.providers`, named `name`, with its client's
    /// credentials, as the PHP package's `register()` adds it. Change
    /// anything else on the entry before adding it.
    pub fn provider(&self, name: &str) -> SsoProvider {
        let state = self.lock();
        let secret = Some(Self::CLIENT_SECRET.to_owned());

        match state.driver {
            Driver::Oidc => SsoProvider::oidc(name, state.issuer.clone(), Self::CLIENT_ID, secret),
            Driver::Google => SsoProvider::google(name, Self::CLIENT_ID, secret),
            Driver::Microsoft => {
                let tenant = state
                    .issuer
                    .trim_start_matches(&format!("{MICROSOFT_AUTHORITY}/"))
                    .trim_end_matches("/v2.0")
                    .to_owned();

                SsoProvider::microsoft(name, Some(tenant), Self::CLIENT_ID, secret)
            }
            Driver::GitHub => SsoProvider::github(name, Self::CLIENT_ID, secret),
            Driver::Apple => {
                drop(state);

                SsoProvider::apple(
                    name,
                    Self::CLIENT_ID,
                    crate::sso::AppleKey {
                        team_id: Self::TEAM_ID.to_owned(),
                        key_id: Self::KEY_ID.to_owned(),
                        private_key: self.private_key(),
                    },
                )
            }
        }
    }

    /// Answer the application's requests to it from now on, until
    /// [`stop`](Self::stop) or until the last clone of it goes.
    ///
    /// # Panics
    ///
    /// Outside the application, as Laravel for Rust's `client::fake()` does.
    #[track_caller]
    pub fn serve(&self) -> &Self {
        self.serve_with(|fake| fake)
    }

    /// The same, with the test's own patterns added to the fake, which
    /// match first.
    ///
    /// # Panics
    ///
    /// Outside the application.
    #[track_caller]
    pub fn serve_with(&self, own: impl FnOnce(HttpFake) -> HttpFake) -> &Self {
        let mut fake = own(client::fake());

        for (pattern, kind) in self.patterns() {
            let provider = self.clone_state();
            fake = fake.with(&pattern, move |request: &Request| {
                provider.answer(kind, request)
            });
        }

        *self.http.lock().unwrap_or_else(PoisonError::into_inner) = Some(fake);

        self
    }

    /// Stop answering the application's requests.
    pub fn stop(&self) {
        self.http
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
    }

    /// The requests the application sent while it was served, as
    /// Laravel for Rust's fake recorded them.
    pub fn sent(&self) -> Vec<Request> {
        self.http
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .as_ref()
            .map(HttpFake::sent)
            .unwrap_or_default()
    }

    /// A handle on the same state that the fake's handlers hold, without
    /// the fake itself, so dropping the provider removes the fake.
    fn clone_state(&self) -> Answering {
        Answering(self.state.clone())
    }

    fn patterns(&self) -> Vec<(String, Endpoint)> {
        let state = self.lock();
        let endpoints = endpoints(&state);

        if state.driver == Driver::GitHub {
            return vec![
                (endpoints.token, Endpoint::Token),
                (format!("{GITHUB_API}/user/emails"), Endpoint::Emails),
                (format!("{GITHUB_API}/user"), Endpoint::User),
            ];
        }

        let mut patterns = vec![
            (endpoints.token, Endpoint::Token),
            (
                format!(
                    "{}/.well-known/openid-configuration",
                    state.issuer.trim_end_matches('/')
                ),
                Endpoint::Discovery,
            ),
            (endpoints.jwks, Endpoint::Keys),
        ];

        if let Some(revocation) = endpoints.revocation {
            patterns.push((revocation, Endpoint::Revoke));
        }

        patterns
    }

    /// Who signs in next: ID token claims for OpenID Connect, added to or
    /// replacing what's there, or for GitHub, the user its API answers
    /// with.
    pub fn sign_in(&self, user: Value) -> &Self {
        if let Value::Object(user) = user {
            self.lock().user.extend(user);
        }

        self
    }

    /// GitHub's list of the user's addresses, as its API answers.
    pub fn with_emails(&self, emails: Vec<Value>) -> &Self {
        self.lock().emails = emails;
        self
    }

    /// The user signed in at it at this moment, and is let straight through
    /// on that session until a request asks for a new sign in.
    pub fn signed_in_at(&self, at: impl Into<laravel::time::Timestamp>) -> &Self {
        self.lock().authenticated_at = Some(at.into().as_second());
        self
    }

    /// When the user last signed in at it, or `None` before they first
    /// have.
    pub fn authenticated_at(&self) -> Option<i64> {
        self.lock().authenticated_at
    }

    /// Let the user through on the session they have even when a request
    /// asks for a new sign in, as a provider that ignores `prompt=login`
    /// and `max_age` would. Its `auth_time` then says how old the session
    /// is.
    pub fn ignoring_reauthentication(&self) -> &Self {
        self.lock().ignores_reauthentication = true;
        self
    }

    /// Send `auth_time` from the fake Microsoft, as an app registration
    /// with the `auth_time` optional claim has the real one do.
    pub fn with_auth_time_claim(&self) -> &Self {
        self.lock().sends_auth_time_claim = true;
        self
    }

    /// The callback URL for a user who signed in at the authorization URL
    /// Keyring sent them to: signing in there if they hadn't, or if it asks
    /// them to again.
    ///
    /// # Panics
    ///
    /// When the URL isn't its authorization endpoint's, or the request is
    /// one the provider would refuse, saying why.
    #[track_caller]
    pub fn approve(&self, authorization_url: &str) -> String {
        let query = self.authorization_request(authorization_url);
        let mut state = self.lock();
        let now = crate::login::unix_now();
        let field = |name: &str| query.get(name).cloned();

        let asked = field("prompt").as_deref() == Some("login")
            || field("max_age").is_some_and(|max_age| {
                state
                    .authenticated_at
                    .is_some_and(|at| now - at > max_age.parse::<i64>().unwrap_or(i64::MAX))
            });

        if state.authenticated_at.is_none() || (asked && !state.ignores_reauthentication) {
            state.authenticated_at = Some(now);
        }

        let sends_auth_time = match state.driver {
            Driver::Google => asks_for_auth_time(&query),
            Driver::Microsoft => state.sends_auth_time_claim,
            Driver::Apple => false,
            _ => true,
        };
        let code = laravel::str::random(40);
        let grant = Grant {
            client_id: field("client_id").unwrap_or_default(),
            redirect_uri: field("redirect_uri").unwrap_or_default(),
            challenge: field("code_challenge"),
            nonce: field("nonce"),
            scope: field("scope").unwrap_or_default(),
            auth_time: state.authenticated_at.filter(|_| sends_auth_time),
        };
        state.codes.insert(code.clone(), grant);

        let mut answer = vec![("code".to_owned(), code)];
        answer.extend(first_authorization(&mut state, &query));

        callback(&state, &query, answer)
    }

    /// The callback URL for a user who said no, or for another error, such
    /// as `access_denied` (Apple's is `user_cancelled_authorize`).
    ///
    /// # Panics
    ///
    /// As [`approve`](Self::approve) does.
    #[track_caller]
    pub fn deny(&self, authorization_url: &str, error: &str) -> String {
        let query = self.authorization_request(authorization_url);

        callback(
            &self.lock(),
            &query,
            vec![("error".to_owned(), error.to_owned())],
        )
    }

    /// Claims to add to the next ID tokens, or to replace. A `null` leaves
    /// one out.
    pub fn with_claims(&self, claims: Value) -> &Self {
        if let Value::Object(claims) = claims {
            self.lock().claims.extend(claims);
        }

        self
    }

    /// JOSE header parameters to add to the next ID tokens, or to replace.
    pub fn with_header(&self, header: Value) -> &Self {
        if let Value::Object(header) = header {
            self.lock().header.extend(header);
        }

        self
    }

    /// Discovery document entries to add, or to replace. A `null` leaves
    /// one out.
    pub fn with_discovery(&self, discovery: Value) -> &Self {
        if let Value::Object(discovery) = discovery {
            self.lock().discovery.extend(discovery);
        }

        self
    }

    /// ID tokens that ran out an hour ago.
    pub fn expired(&self) -> &Self {
        let now = crate::login::unix_now();

        self.with_claims(json!({ "iat": now - 7200, "exp": now - 3600 }))
    }

    /// ID tokens with `"alg": "none"` and no signature.
    pub fn unsigned(&self) -> &Self {
        self.lock().signing = Signing::None;
        self
    }

    /// ID tokens "signed" with HS256, using the public key as the secret:
    /// what a verifier that lets the token pick its algorithm would take.
    pub fn signed_with_public_key_as_secret(&self) -> &Self {
        self.lock().signing = Signing::Secret;
        self
    }

    /// ID tokens signed with a key its key set doesn't list, under a key ID
    /// it doesn't either.
    pub fn signed_with_unpublished_key(&self) -> &Self {
        self.lock().signing = Signing::Unpublished;
        self
    }

    /// Sign with a new key from now on, which its key set lists from now on
    /// too. The old ones stay listed unless `retire_old`.
    pub fn rotate_keys(&self, retire_old: bool) -> &Self {
        let mut state = self.lock();
        let kid = laravel::str::random(16);
        let key = Key::new(state.algorithm);
        state.keys.push((kid.clone(), key));

        if retire_old {
            state.published.clear();
        }
        state.published.push(kid);
        drop(state);

        self
    }

    /// Have its keys name this `issuer`, as Microsoft's say which tenant's
    /// tokens each one signs: its own,
    /// `https://login.microsoftonline.com/{tenantid}/v2.0` by default, or
    /// another tenant's. `None` names none.
    pub fn with_key_issuer(&self, issuer: Option<&str>) -> &Self {
        self.lock().key_issuer = issuer.map(str::to_owned);
        self
    }

    /// Send RFC 9207's `iss` with every callback, and say so in discovery.
    pub fn sends_issuer(&self) -> &Self {
        self.lock().sends_issuer = true;
        self
    }

    /// The client authentication methods its token endpoint takes, and
    /// discovery lists.
    pub fn auth_methods(&self, methods: &[&str]) -> &Self {
        self.lock().auth_methods = methods.iter().map(|method| (*method).to_owned()).collect();
        self
    }

    /// Refuse every code at the token endpoint, with this status and error.
    pub fn fail_exchange(&self, status: u16, error: &str) -> &Self {
        self.lock().exchange_failure = Some((status, error.to_owned()));
        self
    }

    /// Answer every request for metadata, keys or the user API with a
    /// `503`.
    pub fn down(&self) -> &Self {
        self.lock().down = true;
        self
    }

    /// How often Keyring has read its discovery document.
    pub fn discovery_fetches(&self) -> u32 {
        self.lock().discovery_fetches
    }

    /// How often Keyring has read its key set.
    pub fn key_fetches(&self) -> u32 {
        self.lock().key_fetches
    }

    /// An ID token for these claims, signed as the next one would be.
    pub fn id_token(&self, claims: &Map<String, Value>) -> String {
        id_token(&self.lock(), claims)
    }

    /// The public keys its key set lists.
    pub fn jwks(&self) -> Vec<Value> {
        jwks(&self.lock())
    }

    /// The issuer its tokens come from: Microsoft's tenant's, or the one
    /// Keyring is configured with.
    pub fn token_issuer(&self) -> String {
        token_issuer(&self.lock())
    }

    /// The authorization request's query, once it's one the provider
    /// takes.
    #[track_caller]
    fn authorization_request(&self, url: &str) -> HashMap<String, String> {
        let state = self.lock();
        let endpoint = endpoints(&state).authorization;

        let Some(query) = url
            .strip_prefix(&endpoint)
            .and_then(|rest| rest.strip_prefix('?'))
        else {
            panic!("[{url}] is not this provider's authorization endpoint.");
        };
        let query: HashMap<String, String> = url::form_urlencoded::parse(query.as_bytes())
            .into_owned()
            .collect();
        let field = |name: &str| query.get(name).map(String::as_str);

        let problem = if field("response_type") != Some("code") {
            Some("response_type is not \"code\"".to_owned())
        } else if field("client_id") != Some(Self::CLIENT_ID) {
            Some(format!("the client_id is not {}", Self::CLIENT_ID))
        } else if field("redirect_uri").is_none() {
            Some("it has no redirect_uri".to_owned())
        } else if field("state").is_none_or(|state| state.len() < 32) {
            Some("it has no state".to_owned())
        } else if state.driver != Driver::Apple
            && (field("code_challenge_method") != Some("S256") || field("code_challenge").is_none())
        {
            Some("it has no S256 code challenge".to_owned())
        } else if state.driver != Driver::GitHub && field("nonce").is_none() {
            Some("it has no nonce".to_owned())
        } else if state.driver == Driver::Apple
            && field("response_mode") != Some("form_post")
            && field("scope").is_some_and(|scope| !scope.trim().is_empty())
        {
            Some("Apple only sends the name and email back with response_mode=form_post".to_owned())
        } else if state.driver != Driver::Apple
            && field("response_mode").is_some_and(|mode| mode != "query")
        {
            Some("it asks for another response_mode".to_owned())
        } else if field("max_age")
            .is_some_and(|age| age.is_empty() || !age.bytes().all(|byte| byte.is_ascii_digit()))
        {
            Some("its max_age is not a number of seconds".to_owned())
        } else if state.driver == Driver::Google && field("prompt") == Some("login") {
            Some("Google takes no prompt=login".to_owned())
        } else {
            None
        };

        if let Some(problem) = problem {
            panic!("The authorization request is refused: {problem}.");
        }

        query
    }
}

/// Which of its endpoints a request is to.
#[derive(Debug, Clone, Copy)]
enum Endpoint {
    Discovery,
    Keys,
    Token,
    User,
    Emails,
    Revoke,
}

/// What the fake's handlers answer with.
struct Answering(Arc<Mutex<State>>);

impl Answering {
    fn answer(&self, endpoint: Endpoint, request: &Request) -> FakeResponse {
        let mut state = self.0.lock().unwrap_or_else(PoisonError::into_inner);

        match endpoint {
            Endpoint::Discovery => discover(&mut state),
            Endpoint::Keys => {
                state.key_fetches += 1;

                if state.down {
                    client::response().status(503)
                } else {
                    client::response().json(json!({ "keys": jwks(&state) }))
                }
            }
            Endpoint::Token => token(&mut state, request),
            Endpoint::User | Endpoint::Emails => api(&state, endpoint, request),
            Endpoint::Revoke => revoke(&mut state, request),
        }
    }
}

struct Endpoints {
    authorization: String,
    token: String,
    jwks: String,
    revocation: Option<String>,
}

fn endpoints(state: &State) -> Endpoints {
    if state.driver == Driver::GitHub {
        return Endpoints {
            authorization: "https://github.com/login/oauth/authorize".to_owned(),
            token: "https://github.com/login/oauth/access_token".to_owned(),
            jwks: String::new(),
            revocation: None,
        };
    }

    if state.driver == Driver::Apple {
        return Endpoints {
            authorization: format!("{APPLE_ISSUER}/auth/authorize"),
            token: format!("{APPLE_ISSUER}/auth/token"),
            jwks: format!("{APPLE_ISSUER}/auth/keys"),
            revocation: Some(format!("{APPLE_ISSUER}/auth/revoke")),
        };
    }

    let base = state.issuer.trim_end_matches('/');

    Endpoints {
        authorization: format!("{base}/authorize"),
        token: format!("{base}/token"),
        jwks: format!("{base}/keys"),
        revocation: None,
    }
}

fn token_issuer(state: &State) -> String {
    if state.driver == Driver::Microsoft {
        format!("{MICROSOFT_AUTHORITY}/{}/v2.0", state.tenant_id)
    } else {
        state.issuer.clone()
    }
}

fn discover(state: &mut State) -> FakeResponse {
    state.discovery_fetches += 1;

    if state.down {
        return client::response().status(503);
    }

    let issuer = if state.driver != Driver::Microsoft {
        state.issuer.clone()
    } else if state.issuer.contains("/common/") || state.issuer.contains("/organizations/") {
        format!("{MICROSOFT_AUTHORITY}/{{tenantid}}/v2.0")
    } else {
        token_issuer(state)
    };
    let endpoints = endpoints(state);

    let mut document = json!({
        "issuer": issuer,
        "authorization_endpoint": endpoints.authorization,
        "token_endpoint": endpoints.token,
        "jwks_uri": endpoints.jwks,
        "response_types_supported": ["code"],
        "subject_types_supported": ["public"],
        "id_token_signing_alg_values_supported": [state.algorithm.name()],
        "token_endpoint_auth_methods_supported": state.auth_methods,
        "code_challenge_methods_supported": ["S256"],
    })
    .as_object()
    .cloned()
    .unwrap_or_default();
    if state.driver == Driver::Apple {
        document.remove("code_challenge_methods_supported");
        document.insert(
            "revocation_endpoint".to_owned(),
            Value::from(endpoints.revocation.clone().unwrap_or_default()),
        );
        document.insert(
            "response_modes_supported".to_owned(),
            json!(["query", "fragment", "form_post"]),
        );
    }
    if state.sends_issuer {
        document.insert(
            "authorization_response_iss_parameter_supported".to_owned(),
            Value::Bool(true),
        );
    }
    document.extend(state.discovery.clone());
    document.retain(|_, value| !value.is_null());

    client::response().json(Value::Object(document))
}

/// The token endpoint. GitHub answers a refused code with a `200` and the
/// error in the body, as the real one does.
fn token(state: &mut State, request: &Request) -> FakeResponse {
    let github = state.driver == Driver::GitHub;
    let refuse = |error: &str, status: u16| {
        client::response()
            .status(if github { 200 } else { status })
            .json(json!({ "error": error }))
    };

    if let Some((status, error)) = &state.exchange_failure {
        return refuse(error, *status);
    }

    let data = request.data();
    let field = |name: &str| data.get(name).and_then(Value::as_str).map(str::to_owned);
    let grant = field("code").and_then(|code| state.codes.remove(&code));

    let problem = match &grant {
        None => Some("invalid_grant"),
        Some(_) if field("grant_type").as_deref() != Some("authorization_code") => {
            Some("invalid_grant")
        }
        Some(grant) if field("redirect_uri").as_deref() != Some(grant.redirect_uri.as_str()) => {
            Some("invalid_grant")
        }
        Some(Grant {
            challenge: Some(challenge),
            ..
        }) if field("code_verifier").is_none_or(|verifier| {
            URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes())) != *challenge
        }) =>
        {
            Some("invalid_grant")
        }
        Some(grant) if !authenticates(state, request, &grant.client_id) => Some("invalid_client"),
        Some(_) => None,
    };

    let (Some(grant), None) = (grant, problem) else {
        let problem = problem.unwrap_or("invalid_grant");

        return refuse(
            problem,
            if problem == "invalid_client" {
                401
            } else {
                400
            },
        );
    };

    let access_token = format!("fake-access-{}", laravel::str::random(32));
    state.access_tokens.push(access_token.clone());

    if github {
        return client::response().json(json!({
            "access_token": access_token,
            "token_type": "bearer",
            "scope": grant.scope.replace(' ', ","),
        }));
    }

    let now = crate::login::unix_now();
    let mut claims = json!({
        "iss": token_issuer(state),
        "aud": grant.client_id,
        "iat": now,
        "exp": now + 3600,
        "nonce": grant.nonce,
        "auth_time": grant.auth_time,
    })
    .as_object()
    .cloned()
    .unwrap_or_default();
    if state.driver == Driver::Microsoft {
        claims.insert("tid".to_owned(), Value::from(state.tenant_id.clone()));
    }
    claims.extend(state.user.clone());

    let mut answer = json!({
        "access_token": access_token,
        "token_type": "Bearer",
        "expires_in": 3600,
        "id_token": id_token(state, &claims),
    });

    if state.driver == Driver::Apple {
        let refresh_token = format!("fake-refresh-{}", laravel::str::random(32));
        state.refresh_tokens.push(refresh_token.clone());
        answer["refresh_token"] = Value::String(refresh_token);
    }

    client::response().json(answer)
}

/// The fake Apple's revocation endpoint: it takes a token for a client
/// secret the team signed, and answers `200` even for one it doesn't know,
/// as Apple does.
fn revoke(state: &mut State, request: &Request) -> FakeResponse {
    if let Some(status) = state.revocation_failure {
        return client::response()
            .status(status)
            .json(json!({ "error": "server_error" }));
    }

    let data = request.data();
    let field = |name: &str| data.get(name).and_then(Value::as_str).map(str::to_owned);
    let signed = field("client_secret")
        .is_some_and(|secret| signed_by_team(state, &secret, FakeIdentityProvider::CLIENT_ID));

    if field("client_id").as_deref() != Some(FakeIdentityProvider::CLIENT_ID) || !signed {
        return client::response()
            .status(400)
            .json(json!({ "error": "invalid_client" }));
    }

    state.revoked.push(field("token").unwrap_or_default());

    client::response().status(200)
}

/// Whether the client proved who it is in a way the endpoint takes. A
/// client sending no secret at all is a public one.
fn authenticates(state: &State, request: &Request, client_id: &str) -> bool {
    let data = request.data();
    let field = |name: &str| data.get(name).and_then(Value::as_str);
    let takes = |method: &str| state.auth_methods.iter().any(|taken| taken == method);

    if state.driver == Driver::Apple {
        return field("client_id") == Some(client_id)
            && field("client_secret")
                .is_some_and(|secret| signed_by_team(state, secret, client_id));
    }

    if let Some(header) = request.header("authorization") {
        let decoded = header
            .strip_prefix("Basic ")
            .and_then(|encoded| STANDARD.decode(encoded).ok())
            .and_then(|decoded| String::from_utf8(decoded).ok())
            .unwrap_or_default();
        let (id, secret) = decoded.split_once(':').unwrap_or((&decoded, ""));
        let decode = |value: &str| {
            url::form_urlencoded::parse(format!("v={value}").as_bytes())
                .next()
                .map(|(_, value)| value.into_owned())
                .unwrap_or_default()
        };

        return takes("client_secret_basic")
            && decode(id) == client_id
            && decode(secret) == FakeIdentityProvider::CLIENT_SECRET;
    }

    if let Some(secret) = field("client_secret") {
        return takes("client_secret_post")
            && field("client_id") == Some(client_id)
            && secret == FakeIdentityProvider::CLIENT_SECRET;
    }

    field("client_id") == Some(client_id)
}

/// Whether an Apple client secret is one the team signed with its key for
/// this client, as Apple checks it: ES256 under `KEY_ID`, from `TEAM_ID`,
/// for Apple, current, and lasting no more than six months.
fn signed_by_team(state: &State, secret: &str, client_id: &str) -> bool {
    use p256::ecdsa::signature::Verifier;

    let Some(key) = &state.apple_key else {
        return false;
    };
    let mut parts = secret.split('.');
    let (Some(header), Some(claims), Some(signature), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return false;
    };
    let object = |part: &str| {
        URL_SAFE_NO_PAD
            .decode(part)
            .ok()
            .and_then(|bytes| serde_json::from_slice::<Value>(&bytes).ok())
            .unwrap_or_default()
    };
    let (header_object, claims_object) = (object(header), object(claims));
    let now = crate::login::unix_now();
    let (issued, expires) = (claims_object["iat"].as_i64(), claims_object["exp"].as_i64());

    let signed = URL_SAFE_NO_PAD
        .decode(signature)
        .ok()
        .and_then(|bytes| p256::ecdsa::Signature::from_slice(&bytes).ok())
        .is_some_and(|signature| {
            key.verifying_key()
                .verify(format!("{header}.{claims}").as_bytes(), &signature)
                .is_ok()
        });

    signed
        && header_object["alg"] == "ES256"
        && header_object["kid"] == FakeIdentityProvider::KEY_ID
        && claims_object["iss"] == FakeIdentityProvider::TEAM_ID
        && claims_object["sub"] == client_id
        && claims_object["aud"] == APPLE_ISSUER
        && issued.zip(expires).is_some_and(|(issued, expires)| {
            issued <= now + 60 && expires > now && expires - issued <= 15_777_000
        })
}

/// What the fake Apple adds to the callback the first time a user signs in
/// with the app, with the name or email scope: their name, and their
/// address with the email scope. Never again after.
fn first_authorization(
    state: &mut State,
    query: &HashMap<String, String>,
) -> Vec<(String, String)> {
    let subject = state
        .user
        .get("sub")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_owned();
    let scopes: Vec<&str> = query
        .get("scope")
        .map(|scope| scope.split(' ').collect())
        .unwrap_or_default();
    let asks = |scope: &str| scopes.contains(&scope);

    if state.driver != Driver::Apple
        || state.authorized.contains(&subject)
        || !(asks("name") || asks("email"))
    {
        return Vec::new();
    }

    state.authorized.push(subject);

    if let Some(user) = &state.posted_user {
        return vec![("user".to_owned(), user.clone())];
    }

    let mut user = Map::new();
    if asks("name") {
        user.insert(
            "name".to_owned(),
            json!({ "firstName": state.apple_name.0, "lastName": state.apple_name.1 }),
        );
    }
    if asks("email")
        && let Some(email) = state.user.get("email").filter(|email| !email.is_null())
    {
        user.insert("email".to_owned(), email.clone());
    }

    vec![("user".to_owned(), Value::Object(user).to_string())]
}

/// GitHub's user API, for an access token it handed out.
fn api(state: &State, endpoint: Endpoint, request: &Request) -> FakeResponse {
    if state.down {
        return client::response().status(503);
    }

    let token = request
        .header("authorization")
        .and_then(|header| header.strip_prefix("Bearer "))
        .unwrap_or_default();

    if !state.access_tokens.iter().any(|handed| handed == token) {
        return client::response()
            .status(401)
            .json(json!({ "message": "Bad credentials" }));
    }

    match endpoint {
        Endpoint::Emails => client::response().json(Value::Array(state.emails.clone())),
        _ => client::response().json(Value::Object(state.user.clone())),
    }
}

fn id_token(state: &State, claims: &Map<String, Value>) -> String {
    let (mut kid, mut key) = state.keys.last().cloned().expect("the provider has a key");

    if state.signing == Signing::Unpublished {
        kid = laravel::str::random(16);
        key = Key::new(state.algorithm);
    }

    let algorithm = match state.signing {
        Signing::None => "none",
        Signing::Secret => "HS256",
        Signing::Key | Signing::Unpublished => state.algorithm.name(),
    };

    let mut header = json!({ "alg": algorithm, "typ": "JWT", "kid": kid })
        .as_object()
        .cloned()
        .unwrap_or_default();
    header.extend(state.header.clone());
    header.retain(|_, value| !value.is_null());

    let mut claims = claims.clone();
    claims.extend(state.claims.clone());
    claims.retain(|_, value| !value.is_null());

    let signed = format!(
        "{}.{}",
        URL_SAFE_NO_PAD.encode(Value::Object(header).to_string()),
        URL_SAFE_NO_PAD.encode(Value::Object(claims).to_string())
    );

    let signature = match state.signing {
        Signing::None => Vec::new(),
        Signing::Secret => {
            use hmac::{Hmac, KeyInit, Mac};

            let mut mac = Hmac::<Sha256>::new_from_slice(&key.public_secret())
                .expect("HMAC takes a key of any length");
            mac.update(signed.as_bytes());
            mac.finalize().into_bytes().to_vec()
        }
        Signing::Key | Signing::Unpublished => key.sign(state.algorithm, signed.as_bytes()),
    };

    format!("{signed}.{}", URL_SAFE_NO_PAD.encode(signature))
}

fn jwks(state: &State) -> Vec<Value> {
    state
        .published
        .iter()
        .filter_map(|kid| {
            let (_, key) = state.keys.iter().find(|(id, _)| id == kid)?;
            let mut jwk = key.jwk();
            jwk.insert("kid".to_owned(), Value::from(kid.clone()));
            jwk.insert("use".to_owned(), Value::from("sig"));
            jwk.insert("alg".to_owned(), Value::from(state.algorithm.name()));

            if let Some(issuer) = &state.key_issuer {
                jwk.insert("issuer".to_owned(), Value::from(issuer.clone()));
            }

            Some(Value::Object(jwk))
        })
        .collect()
}

/// Whether the request's `claims` parameter asks for `auth_time` in the ID
/// token.
fn asks_for_auth_time(query: &HashMap<String, String>) -> bool {
    query
        .get("claims")
        .and_then(|claims| serde_json::from_str::<Value>(claims).ok())
        .is_some_and(|claims| {
            claims["id_token"]
                .as_object()
                .is_some_and(|id_token| id_token.contains_key("auth_time"))
        })
}

fn callback(
    state: &State,
    request: &HashMap<String, String>,
    mut answer: Vec<(String, String)>,
) -> String {
    answer.push((
        "state".to_owned(),
        request.get("state").cloned().unwrap_or_default(),
    ));

    if state.sends_issuer {
        answer.push(("iss".to_owned(), token_issuer(state)));
    }

    let redirect = request.get("redirect_uri").cloned().unwrap_or_default();
    let query: String = url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(answer)
        .finish();

    format!(
        "{redirect}{}{query}",
        if redirect.contains('?') { '&' } else { '?' }
    )
}
