//! Setting up a new authenticator, as the PHP package's `Enrollable`
//! factors and `EnrollmentStore` do it: always two steps. Beginning shows
//! the user what they need (a QR code, recovery codes, options for the
//! browser) and keeps what checks it with the session; confirming proves it
//! works, and only then is anything stored.

use std::time::Duration;

use laravel::auth::Authenticatable;
use laravel::cache;
use laravel::notification::ReceivesMail;
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value, json};
use sha1::{Digest, Sha1};

use crate::changes::{self, Adding, invalid};
use crate::config::KeyringConfig;
use crate::login::authenticators::Authenticator;
use crate::login::registration::{self, Holder, Registration};
use crate::login::{Factor, RecoveryCodes, keyring, passkeys, totp, unix_now};
use crate::user::IntegerId;

/// Where enrollments are kept in the session, by factor: the PHP package's
/// `EnrollmentStore::KEY`.
const KEY: &str = "keyring.enrollment";

pub(crate) const EXPIRED: &str = "Setting this up took too long. Please start again.";
pub(crate) const INVALID: &str = "That didn't work. Check it and try again.";

/// An authenticator being set up: what checks it stays here until it's
/// confirmed. Its ID is what the server remembers it by once it has been
/// confirmed, so it can't be again.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Enrollment {
    pub id: String,
    pub factor: String,
    pub state: Map<String, Value>,
    pub expires_at: i64,
    /// The account that began it, `type:id`: what it remembers was given by
    /// them, and holds for no other.
    pub user: String,
}

impl Enrollment {
    pub fn state_str(&self, key: &str) -> Option<&str> {
        self.state.get(key).and_then(Value::as_str)
    }

    pub fn state_bool(&self, key: &str) -> bool {
        self.state.get(key).and_then(Value::as_bool) == Some(true)
    }
}

/// The account an enrollment is kept for.
pub(crate) fn owner<U>(user: &U, config: &KeyringConfig) -> laravel::Result<String>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    Ok(format!(
        "{}:{}",
        config.authenticatable_type,
        user.auth_id().to_i64()?
    ))
}

fn key(factor: &Factor) -> String {
    format!("{KEY}.{}", factor.key())
}

/// Where the cache keeps the session's enrollment of this factor.
fn cache_key(session: &Session, factor: &Factor) -> String {
    let owner = format!("{}|{}", session.id(), factor.key());

    format!(
        "keyring:enrollment:{}",
        hex::encode(Sha1::digest(owner.as_bytes()))
    )
}

/// How long the cache keeps what's about the enrollment: a second longer
/// than it lasts, so its own expiry ends it.
fn lasts(enrollment: &Enrollment) -> Duration {
    let left = enrollment.expires_at.saturating_sub(unix_now());

    Duration::from_secs(u64::try_from(left).unwrap_or(0).max(1) + 1)
}

/// Keep the enrollment, encrypted with the application key as the PHP
/// package's `EncryptedSession` keeps it, in place of any of its factor: in
/// the session and in the cache.
///
/// The whole session is saved as each request ends, so a slower request
/// that started before this one saves it without the enrollment, or with an
/// older one. The newest of the two counts. The session's is for a session
/// given a new ID meanwhile, and for a cache that lost it or has an older
/// one (one per process, say, or one that failed for a while).
///
/// The one it replaces is claimed, so it can't be confirmed when an older
/// copy of the session brings it back: that would save recovery codes other
/// than the ones shown last.
pub(crate) async fn put(session: &Session, enrollment: &Enrollment) -> laravel::Result<()> {
    let factor = Factor::from_key(&enrollment.factor);

    if let Some(replaced) = newest(session, &factor).await? {
        claim(&replaced).await?;
    }

    let encrypted = laravel::crypt::encrypt(enrollment)?;

    session.put(&key(&factor), encrypted.clone());

    cache::put(&cache_key(session, &factor), encrypted, lasts(enrollment)).await
}

/// What's kept of the factor's enrollment, in the cache or the session,
/// whichever has the one begun last. One that can't be read back is `None`.
async fn newest(session: &Session, factor: &Factor) -> laravel::Result<Option<Enrollment>> {
    let open = |payload: String| laravel::crypt::decrypt::<Enrollment>(&payload).ok();
    let stored = cache::get::<String>(&cache_key(session, factor))
        .await?
        .and_then(open);
    let held = session.get::<String>(&key(factor)).and_then(open);

    Ok(match (stored, held) {
        (Some(stored), Some(held)) if held.expires_at > stored.expires_at => Some(held),
        (stored, held) => stored.or(held),
    })
}

/// The user's enrollment of this factor, if one is in progress. One begun
/// by another account, or that has expired, reads as gone.
pub(crate) async fn get(
    session: &Session,
    factor: &Factor,
    owner: &str,
) -> laravel::Result<Option<Enrollment>> {
    Ok(match newest(session, factor).await? {
        Some(enrollment) if enrollment.expires_at >= unix_now() && enrollment.user == owner => {
            Some(enrollment)
        }
        Some(_) => {
            forget(session, factor).await;

            None
        }
        None => None,
    })
}

/// Whether the user may add a sign-in method: the application's
/// `allow_enrollment_when()`, or Keyring's own rule. See
/// `Actions::allows_enrollment()`.
pub(crate) async fn allowed<U>(user: &U, config: &KeyringConfig) -> laravel::Result<bool>
where
    U: Authenticatable,
{
    crate::actions::of::<U>()
        .await?
        .allows_enrollment(user, config)
        .await
}

/// Whether the user may add a sign-in method, as the PHP package's
/// `Keyring::allowsEnrollment()`: the application's
/// [`allow_enrollment_when()`](crate::KeyringServiceProvider::allow_enrollment_when)
/// when it gave one, or else Keyring's own rule (a user type that derives
/// `MustVerifyEmail` has verified its address).
///
/// # Errors
///
/// The application's gate's error, or, with registration on and nothing to
/// prove addresses, an error saying what to change, as the PHP package's
/// `EmailVerificationRequired`.
pub async fn allows_enrollment<U>(user: &U) -> laravel::Result<bool>
where
    U: Authenticatable,
{
    let config = laravel::config().section::<KeyringConfig>().clone();

    allowed(user, &config).await
}

/// Forget every enrollment in progress, as a new sign in does: they were
/// begun by whoever was signed in before. The cache's are under the
/// session's old ID, so they're out of reach.
pub(crate) fn forget_all(session: &Session) {
    session.forget(KEY);
}

/// The cache failing here is only reported: a confirmed enrollment is
/// claimed, so what's left of it adds nothing, and the answer may hold
/// recovery codes shown only once.
pub(crate) async fn forget(session: &Session, factor: &Factor) {
    session.forget(&key(factor));

    if let Err(error) = cache::forget(&cache_key(session, factor)).await {
        laravel::report(error);
    }
}

/// Take the enrollment's one confirmation: true the first time, false
/// after. Forgetting it clears the session, but an earlier copy of the
/// session (one a slower request saves again, say) still has it, so it's
/// remembered on the server, in the cache, until it would have expired.
pub(crate) async fn claim(enrollment: &Enrollment) -> laravel::Result<bool> {
    cache::add(
        &format!(
            "keyring:enrolled:{}",
            hex::encode(Sha1::digest(enrollment.id.as_bytes()))
        ),
        true,
        lasts(enrollment),
    )
    .await
}

/// Whether the factor is one users can add themselves here. A link to an
/// identity provider is, once single sign-on is on with a provider.
pub(crate) fn enrollable(factor: &Factor, config: &KeyringConfig) -> bool {
    if *factor == Factor::Sso {
        return crate::sso::enabled(config);
    }

    // Every user has it while the codes sign in, so there's nothing to add.
    if *factor == Factor::EmailCode && crate::config::EmailCodes::signs_in(config) {
        return false;
    }

    config.registers(factor)
        && (matches!(
            factor,
            Factor::Totp
                | Factor::Recovery
                | Factor::Passkey
                | Factor::SecurityKey
                | Factor::Key(_)
                | Factor::EmailCode
                | Factor::Code(_)
        ) || crate::second::enrollable(factor))
}

/// The name the user gave a new authenticator, or the default, as the PHP
/// package's `nameFrom()`: trimmed, and cut to 64 columns as Laravel's
/// `Str::limit()` cuts, by `mb_strwidth()`'s count, where a wide character
/// such as a CJK one takes two.
pub(crate) fn name_from(input: &Map<String, Value>, default: &str) -> String {
    let name = input
        .get("name")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .trim();
    let name = limit(name, 64);

    if name.is_empty() {
        default.to_owned()
    } else {
        name
    }
}

/// `Str::limit($value, $width, '')`: the text as it is when it fits, or as
/// much of it as fits, with the spaces at its end trimmed.
pub(crate) fn limit(value: &str, width: usize) -> String {
    let columns = |character: char| {
        unicode_width::UnicodeWidthChar::width(character)
            .unwrap_or(1)
            .max(1)
    };

    if value.chars().map(columns).sum::<usize>() <= width {
        return value.to_owned();
    }

    let mut used = 0;
    let cut: String = value
        .chars()
        .take_while(|character| {
            used += columns(*character);
            used <= width
        })
        .collect();

    cut.trim_end().to_owned()
}

/// What beginning gives: what the user sees, and what's kept to check it.
pub(crate) struct Begun {
    pub props: Value,
    pub state: Map<String, Value>,
}

/// Begin enrolling the factor, as each of the PHP package's factors'
/// `beginEnrollment()` does. A code factor sends its first code here.
pub(crate) async fn begin<U>(
    factor: &Factor,
    user: &U,
    request: &laravel::http::Request,
    input: &Map<String, Value>,
    config: &KeyringConfig,
    encrypter: &laravel::crypt::Encrypter,
) -> laravel::Result<Begun>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    let address = user.mail_address();
    // The name the user signs in with, as the PHP package takes the username
    // attribute. Laravel for Rust's user only says its address and its ID, so
    // a user with no address is named by their ID, never left blank.
    let email = match &address {
        Some(address) => address.email().to_owned(),
        None => user.auth_id().to_i64()?.to_string(),
    };

    match factor {
        Factor::Totp => {
            let settings = config
                .factors
                .totp
                .as_ref()
                .ok_or_else(|| laravel::abort(404))?;
            let secret = totp::new_secret()?;
            let issuer = settings
                .issuer
                .clone()
                .unwrap_or_else(|| laravel::config().app.name.clone());
            let algorithm = settings.algorithm.key();
            let url = format!(
                "otpauth://totp/{}:{}?secret={secret}&issuer={}&algorithm={}&digits=6&period=30",
                raw_url_encode(&issuer),
                raw_url_encode(&email),
                raw_url_encode(&issuer),
                algorithm.to_uppercase(),
            );

            let mut state = Map::new();
            state.insert("secret".into(), json!(secret));
            state.insert("algorithm".into(), json!(algorithm));
            state.insert("name".into(), json!(name_from(input, "Authenticator app")));

            Ok(Begun {
                props: json!({
                    "secret": secret,
                    "algorithm": algorithm.to_uppercase(),
                    "url": url,
                    "qr": qr(&url)?,
                }),
                state,
            })
        }
        Factor::Recovery => {
            let count = config
                .factors
                .recovery_codes
                .as_ref()
                .ok_or_else(|| laravel::abort(404))?
                .count;
            let set = RecoveryCodes::generate_count(count, encrypter)?;

            let mut state = Map::new();
            state.insert("secret".into(), json!(set.secret));

            Ok(Begun {
                props: json!({ "codes": set.codes }),
                state,
            })
        }
        Factor::Passkey | Factor::SecurityKey | Factor::Key(_) => {
            let profile = config
                .webauthn
                .profile(factor)
                .ok_or_else(|| laravel::abort(404))?;
            let handle = passkeys::user_handle(config, encrypter, user.auth_id().to_i64()?).await?;
            let display = address
                .as_ref()
                .and_then(|address| {
                    address
                        .name()
                        .filter(|name| !name.trim().is_empty())
                        .map(str::to_owned)
                })
                .unwrap_or_else(|| email.clone());
            // Every key the user has, unconfirmed ones too, so the browser
            // doesn't make a second one on the same authenticator.
            let keys =
                crate::login::authenticators::load_keys(config, user.auth_id().to_i64()?).await?;
            let exclude: Vec<&Authenticator> = keys.iter().collect();
            let issued = registration::creation_options(
                config,
                &profile,
                config.webauthn.is_passkey(factor),
                &Holder {
                    handle: &handle,
                    name: &email,
                    display_name: &display,
                },
                &exclude,
            )?;

            let mut state = Map::new();
            state.insert("options".into(), json!(issued.kept));

            Ok(Begun {
                props: json!({ "options": issued.browser }),
                state,
            })
        }
        Factor::EmailCode | Factor::Code(_) => {
            crate::codes::begin_enrollment(factor, user, input, config, encrypter).await
        }
        // A factor of the application's own begins as it says, and the
        // name the user gave is kept for the confirm.
        Factor::Primary(_) | Factor::Second(_) => {
            let (enrolls, default_name) = crate::second::enrolls::<U>(factor)
                .await?
                .ok_or_else(|| laravel::abort(404))?;
            let begun = enrolls.begin(user, request, input).await?;

            let mut state = begun.state;
            state.insert(OWN_NAME.into(), json!(name_from(input, &default_name)));

            Ok(Begun {
                props: Value::Object(begun.props),
                state,
            })
        }
        _ => Err(laravel::abort(404)),
    }
}

/// Whether a credential ID a factor of the application's own gave its new
/// authenticator can't be kept: longer than the column allows, or already
/// another authenticator's. Its confirm is then answered as a wrong proof.
///
/// One of the user's own `authenticators` of a factor they can have only
/// one of doesn't count: adding the new one replaces it, as the PHP
/// package deletes it before saving the new one, so the same credential
/// can be added again.
pub(crate) async fn credential_taken(
    id: Option<&str>,
    factor: &Factor,
    authenticators: &[Authenticator],
) -> laravel::Result<bool> {
    let Some(id) = id else {
        return Ok(false);
    };

    if id.len() > 512 {
        return Ok(true);
    }

    let found =
        laravel::db::query!("SELECT id FROM keyring_authenticators WHERE credential_id = {id}")
            .scalar::<String>()
            .await?;

    Ok(found.is_some_and(|row| {
        factor.multiple()
            || !authenticators
                .iter()
                .any(|replaced| replaced.id == row && &replaced.factor == factor)
    }))
}

/// Where an enrollment of a factor of the application's own keeps the name
/// it began with.
const OWN_NAME: &str = "keyring.name";

/// The QR code for an `otpauth://` URL, as an SVG 192 pixels across with no
/// margin, without the XML declaration, as the PHP package draws it.
fn qr(url: &str) -> laravel::Result<String> {
    let code = qrcode::QrCode::new(url.as_bytes())
        .map_err(|error| laravel::Error::msg(error.to_string()))?;
    let svg = code
        .render::<qrcode::render::svg::Color<'_>>()
        .min_dimensions(192, 192)
        .quiet_zone(false)
        .build();

    Ok(match svg.find("<svg") {
        Some(start) => svg[start..].trim().to_owned(),
        None => svg,
    })
}

/// PHP's `rawurlencode()`: everything but letters, digits and `-_.~`
/// percent-encoded.
fn raw_url_encode(value: &str) -> String {
    value
        .bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => {
                char::from(byte).to_string()
            }
            other => format!("%{other:02X}"),
        })
        .collect()
}

/// Validate the fields confirming the factor takes, as the PHP package's
/// `enrollmentRules()` and the controller's: the factor's own, an optional
/// `name`, and `sign_out_others`.
pub(crate) fn validate(factor: &Factor, input: &Map<String, Value>) -> laravel::Result<()> {
    let mut errors = InvalidInput::new();

    match factor {
        // Required text no longer than the factor's rule takes: 16
        // characters for an authenticator app, 32 for a code factor.
        Factor::Totp | Factor::EmailCode | Factor::Code(_) => {
            let max = factor.max_input().unwrap_or(usize::MAX);

            match input.get("code") {
                None | Some(Value::Null) => {
                    errors.add("code", "The code field is required.");
                }
                Some(Value::String(code)) if code.is_empty() => {
                    errors.add("code", "The code field is required.");
                }
                Some(Value::String(code)) if code.chars().count() > max => {
                    errors.add(
                        "code",
                        format!("The code field must not be greater than {max} characters."),
                    );
                }
                Some(Value::String(_)) => {}
                Some(_) => {
                    errors.add("code", "The code field must be a string.");
                }
            }
        }
        Factor::Passkey | Factor::SecurityKey | Factor::Key(_) => {
            crate::login::challenge::credential(input)?;
        }
        _ => {}
    }

    // Recovery codes take no fields of their own, so no name either.
    if *factor != Factor::Recovery
        && let Some(message) = name_error(as_laravel_reads(input.get("name")).as_ref(), true)
    {
        errors.add("name", message);
    }

    if let Some(value) = input.get("sign_out_others")
        && boolean(value).is_none()
    {
        errors.add(
            "sign_out_others",
            "The sign out others field must be true or false.",
        );
    }

    if errors.is_empty() {
        Ok(())
    } else {
        Err(errors.into())
    }
}

/// A field as Laravel's `TrimStrings` and `ConvertEmptyStringsToNull`
/// middleware hand it to the PHP package: text trimmed, and text that's
/// left empty as `null`. So a name of spaces is no name.
pub(crate) fn as_laravel_reads(value: Option<&Value>) -> Option<Value> {
    match value? {
        Value::String(text) => {
            let trimmed = text.trim();

            Some(if trimmed.is_empty() {
                Value::Null
            } else {
                Value::String(trimmed.to_owned())
            })
        }
        other => Some(other.clone()),
    }
}

/// What's wrong with a name, as the PHP package's `nameRules()` sees it:
/// text of up to 64 characters with no NUL in it. `nullable` takes `null`.
pub(crate) fn name_error(value: Option<&Value>, nullable: bool) -> Option<&'static str> {
    match value {
        None => None,
        Some(Value::Null) if nullable => None,
        Some(Value::String(name)) if name.contains('\0') => {
            Some("The name has characters that aren't valid text.")
        }
        Some(Value::String(name)) if name.chars().count() > 64 => {
            Some("The name field must not be greater than 64 characters.")
        }
        Some(Value::String(_)) => None,
        Some(_) => Some("The name field must be a string."),
    }
}

/// A value as Laravel's `boolean` rule takes it: true, false, 1, 0, "1" or
/// "0".
pub(crate) fn boolean(value: &Value) -> Option<bool> {
    match value {
        Value::Bool(value) => Some(*value),
        Value::Number(number) if number.as_i64() == Some(1) => Some(true),
        Value::Number(number) if number.as_i64() == Some(0) => Some(false),
        Value::String(text) if text == "1" => Some(true),
        Value::String(text) if text == "0" => Some(false),
        _ => None,
    }
}

/// Check the proof that the enrollment works, as each of the PHP package's
/// factors' `confirmEnrollment()` does: the authenticator to save, or
/// `None` when the proof is wrong. An error is a refusal of its own, such
/// as recovery codes with nothing to back up.
#[allow(clippy::too_many_arguments, reason = "each is what one factor needs")]
pub(crate) async fn confirm<U: Sync + 'static>(
    factor: &Factor,
    user: &U,
    request: &laravel::http::Request,
    enrollment: &Enrollment,
    input: &Map<String, Value>,
    authenticators: &[Authenticator],
    session: &Session,
    config: &KeyringConfig,
    encrypter: &laravel::crypt::Encrypter,
) -> laravel::Result<Option<Adding>> {
    match factor {
        Factor::Totp => {
            let (Some(secret), Some(code)) = (
                enrollment.state_str("secret"),
                input.get("code").and_then(Value::as_str),
            ) else {
                return Ok(None);
            };

            let Some(settings) = &config.factors.totp else {
                return Ok(None);
            };

            // The digest the app was shown, even if the setting changed
            // since.
            let shown = enrollment.state_str("algorithm").unwrap_or("sha1");
            let Some(algorithm) = totp::Algorithm::named(shown) else {
                return Ok(None);
            };

            let Some(step) = totp::enrollment_step(secret, algorithm, code, settings.window) else {
                return Ok(None);
            };

            let mut meta = Map::new();
            meta.insert("last_timestep".into(), json!(step));
            meta.insert("algorithm".into(), json!(shown));

            Ok(Some(Adding {
                secret: Some(secret.to_owned()),
                meta,
                ..Adding::new(
                    Factor::Totp,
                    name_from(
                        input,
                        enrollment.state_str("name").unwrap_or("Authenticator app"),
                    ),
                )
            }))
        }
        Factor::Recovery => {
            // Codes are a fallback, so the first set needs a real second
            // factor to back up. A live set can be replaced.
            if !keyring::has_factor_to_recover(authenticators)
                && !keyring::has_recovery_codes(authenticators)
            {
                return Err(invalid(
                    "authenticator",
                    "Recovery codes back up another second factor. Add one first, like an \
                     authenticator app or a passkey.",
                ));
            }

            Ok(Some(Adding {
                secret: enrollment.state_str("secret").map(str::to_owned),
                ..Adding::new(Factor::Recovery, "Recovery codes")
            }))
        }
        Factor::Passkey | Factor::SecurityKey | Factor::Key(_) => {
            confirm_key(factor, enrollment, input, session, config).await
        }
        Factor::EmailCode | Factor::Code(_) => {
            crate::codes::confirm_enrollment(
                factor,
                enrollment,
                input,
                authenticators,
                config,
                encrypter,
            )
            .await
        }
        Factor::Primary(_) | Factor::Second(_) => {
            let Some((enrolls, default_name)) = crate::second::enrolls::<U>(factor).await? else {
                return Ok(None);
            };
            // What the factor kept, without what Keyring keeps beside it.
            let state: Map<String, Value> = enrollment
                .state
                .iter()
                .filter(|(key, _)| !key.starts_with("keyring."))
                .map(|(key, value)| (key.clone(), value.clone()))
                .collect();

            let Some(new) = enrolls.confirm(user, &state, request, input).await? else {
                return Ok(None);
            };
            let name = new
                .name
                .filter(|name| !name.trim().is_empty())
                .unwrap_or_else(|| {
                    name_from(
                        input,
                        enrollment.state_str(OWN_NAME).unwrap_or(&default_name),
                    )
                });

            if credential_taken(new.credential_id.as_deref(), factor, authenticators).await? {
                return Ok(None);
            }

            Ok(Some(Adding {
                secret: new.secret,
                meta: new.meta,
                credential_id: new.credential_id,
                ..Adding::new(factor.clone(), name)
            }))
        }
        _ => Ok(None),
    }
}

/// A key's registration, as the PHP package's `WebAuthn::confirmEnrollment()`:
/// its options are spent whether or not this works, in this session and on
/// the server.
async fn confirm_key(
    factor: &Factor,
    enrollment: &Enrollment,
    input: &Map<String, Value>,
    session: &Session,
    config: &KeyringConfig,
) -> laravel::Result<Option<Adding>> {
    forget(session, factor).await;

    let options = match enrollment.state_str("options") {
        Some(options) => passkeys::once(options, enrollment.expires_at, unix_now()).await?,
        None => None,
    };

    // Answered before, in another copy of the session.
    let Some(options) = options else {
        return Err(changes::invalid_because(
            crate::http::RefusalReason::Expired,
            factor.error_key(),
            EXPIRED,
        ));
    };

    let profile = config
        .webauthn
        .profile(factor)
        .ok_or_else(|| laravel::abort(404))?;
    let credential = crate::login::challenge::credential(input)?;

    let registered = match registration::register(config, &profile, credential, &options) {
        Registration::Registered(registered) => registered,
        Registration::Invalid => return Ok(None),
        // "Check it and try again" would send someone round in circles with
        // a key this factor will never take.
        Registration::NotAccepted => {
            return Err(invalid(
                factor.error_key(),
                "This key couldn't be added. Only certain security keys are accepted here, and \
                 this doesn't appear to be one of them.",
            ));
        }
    };

    // None at all, which no key would send, or longer than the column
    // allows.
    if registered.credential_id.is_empty() || registered.credential_id.len() > 512 {
        return Ok(None);
    }

    // Already registered, to anyone.
    let id = registered.credential_id.clone();
    let taken =
        laravel::db::query!("SELECT id FROM keyring_authenticators WHERE credential_id = {id}")
            .scalar::<String>()
            .await?
            .is_some();

    if taken {
        return Ok(None);
    }

    let mut meta = Map::new();
    meta.insert("user_verified".into(), json!(registered.user_verified));
    meta.insert("backup_eligible".into(), json!(registered.backup_eligible));
    meta.insert("backed_up".into(), json!(registered.backed_up));

    let default = if factor.is_passkey() {
        "Passkey"
    } else {
        "Security key"
    };

    Ok(Some(Adding {
        meta,
        credential_id: Some(registered.credential_id.clone()),
        public_key: Some(registered.record.clone()),
        sign_count: registered.sign_count,
        aaguid: Some(registered.aaguid.clone()),
        attestation: registered.attestation.clone(),
        transports: registered.transports.clone(),
        ..Adding::new(factor.clone(), name_from(input, default))
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_trimmed_and_cut_to_64_characters() {
        let mut input = Map::new();
        assert_eq!(name_from(&input, "Passkey"), "Passkey");

        input.insert("name".into(), json!("  Laptop  "));
        assert_eq!(name_from(&input, "Passkey"), "Laptop");

        input.insert("name".into(), json!("x".repeat(70)));
        assert_eq!(name_from(&input, "Passkey").len(), 64);

        input.insert("name".into(), json!(42));
        assert_eq!(name_from(&input, "Passkey"), "Passkey");

        // A wide character takes two of the 64 columns.
        input.insert("name".into(), json!("鍵".repeat(40)));
        assert_eq!(name_from(&input, "Passkey").chars().count(), 32);
    }

    #[test]
    fn urls_are_encoded_as_phps_rawurlencode() {
        assert_eq!(
            raw_url_encode("taylor+1@example.com"),
            "taylor%2B1%40example.com"
        );
        assert_eq!(raw_url_encode("My App"), "My%20App");
        assert_eq!(raw_url_encode("a-b_c.d~e"), "a-b_c.d~e");
    }

    #[test]
    fn a_qr_code_is_an_svg() {
        let svg = qr("otpauth://totp/App:taylor%40example.com?secret=ABC").unwrap();

        assert!(svg.starts_with("<svg"), "{svg}");
        assert!(svg.ends_with("</svg>"), "{svg}");
    }

    #[test]
    fn booleans_are_what_laravels_rule_takes() {
        for (value, expected) in [
            (json!(true), Some(true)),
            (json!(0), Some(false)),
            (json!("1"), Some(true)),
            (json!("yes"), None),
            (json!(2), None),
        ] {
            assert_eq!(boolean(&value), expected, "{value}");
        }
    }
}
