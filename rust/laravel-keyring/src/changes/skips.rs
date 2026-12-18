//! Making one change while the account is frozen, for an owner who proves a
//! sign-in method the account has had for `established_after`, and since
//! before this session signed in, as the PHP package's `FreezeSkips`: a
//! passkey or security key, or an authenticator app where `skip_with_totp`
//! allows it. Never recovery codes or the password: whoever holds the
//! session may have those.
//!
//! The proof comes in the request that makes the change, as `proof`, and
//! only counts for that change. A key answers a challenge issued for that
//! change alone (`remove` an authenticator, `rename` one to a given name,
//! or `replace` a factor's), kept in this session with the account it's
//! for, and claimed on the server by its first answer, whichever copy of
//! the session it comes back in.

use std::time::Duration;

use laravel::auth::Authenticatable;
use laravel::cache;
use laravel::http::Request;
use laravel::session::Session;
use serde_json::{Map, Value, json};
use sha1::Sha1;
use sha2::{Digest, Sha256};

use super::invalid;
use crate::config::KeyringConfig;
use crate::login::authenticators::Authenticator;
use crate::login::{Factor, passkeys, unix_now};
use crate::sessions;
use crate::user::IntegerId;

/// Where a challenge waits, one per factor: the PHP package's
/// `FreezeSkips::OPTIONS`.
const OPTIONS: &str = "keyring.freeze_skip";

/// Forget every proof's options, as a new sign in does: they were asked for
/// by whoever was signed in before.
pub(crate) fn forget_all(session: &laravel::session::Session) {
    session.forget(OPTIONS);
}

/// The changes a proof can be for.
pub(crate) const ACTIONS: [&str; 4] = ["remove", "replace", "rename", "email"];

pub(crate) const NOT_ESTABLISHED: &str =
    "Only a sign-in method you've had for a while, since before you signed in, can do this now.";
const INVALID: &str = "That didn't prove it's you. Try again.";

/// The authenticators that can prove a change in this session: of a factor
/// that may, added at least `established_after` ago and before this session
/// signed in. None when there's no record of when it did.
async fn provers(
    session: &Session,
    authenticators: &[Authenticator],
    config: &KeyringConfig,
    action: Option<&str>,
) -> laravel::Result<Vec<Authenticator>> {
    let Some(id) = session.get::<String>(sessions::KEY) else {
        return Ok(Vec::new());
    };
    let Some(record) = sessions::find(&id).await? else {
        return Ok(Vec::new());
    };

    let after =
        i64::try_from(config.authenticator_changes.established_after.as_secs()).unwrap_or(i64::MAX);
    let before = record
        .authenticated_at
        .min(unix_now().saturating_sub(after));

    Ok(authenticators
        .iter()
        .filter(|authenticator| {
            !authenticator.is_virtual()
                && authenticator
                    .created_at
                    .is_some_and(|created_at| created_at < before)
                && may_prove(authenticator, config, action)
        })
        .cloned()
        .collect())
}

/// Whether it can prove a change: a phishing-resistant factor that answers
/// challenges (a key or custom phishing-resistant factor), or an authenticator
/// app when `skip_with_totp` says so (never for an email change, which only
/// takes a signature of a key).
fn may_prove(authenticator: &Authenticator, config: &KeyringConfig, action: Option<&str>) -> bool {
    (authenticator.factor.phishing_resistant() && authenticator.factor.answers_challenges())
        || (authenticator.factor == Factor::Totp
            && config.authenticator_changes.skip_with_totp
            && action != Some("email"))
}

/// The factors that could prove a change in this session, by key: what a
/// refusal tells the client it can try.
pub(crate) async fn factors(
    session: &Session,
    authenticators: &[Authenticator],
    config: &KeyringConfig,
) -> laravel::Result<Vec<String>> {
    let mut factors: Vec<String> = Vec::new();

    for prover in provers(session, authenticators, config, None).await? {
        let key = prover.factor.key().to_owned();

        if !factors.contains(&key) {
            factors.push(key);
        }
    }

    Ok(factors)
}

/// The change a challenge is for. A rename is bound to the name it gives; an
/// email change normalises its address so case and spaces match.
pub(crate) fn change(action: &str, target: &str, name: Option<&str>) -> String {
    let target = if action == "email" {
        crate::login::normalise_username(target)
    } else {
        target.to_owned()
    };

    match name {
        Some(name) => format!(
            "{action}:{target}:{}",
            hex::encode(Sha256::digest(name.as_bytes()))
        ),
        None => format!("{action}:{target}"),
    }
}

fn owner(config: &KeyringConfig, id: i64) -> String {
    format!("{}:{id}", config.authenticatable_type)
}

/// How long a challenge can be answered for: as long as a usernameless sign
/// in's, and never shorter than the browser is told to wait.
fn lifetime(config: &KeyringConfig) -> i64 {
    let lasts = config
        .webauthn
        .login_options_for
        .max(config.webauthn.timeout)
        .as_secs_f64()
        .ceil();

    #[expect(clippy::cast_possible_truncation, reason = "a whole number of seconds")]
    let lasts = lasts as i64;

    lasts
}

/// A challenge for one of the user's established authenticators of this
/// factor to answer, good for this one change, as the PHP package's
/// `FreezeSkips::options()`: for a key, the options its browser signs. It's
/// kept in the session until it's answered.
#[expect(clippy::too_many_arguments, reason = "options for a specific action")]
pub(crate) async fn options<U>(
    user: &U,
    session: &Session,
    authenticators: &[Authenticator],
    factor: &Factor,
    action: &str,
    target: &str,
    name: Option<&str>,
    config: &KeyringConfig,
) -> laravel::Result<Value>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let keys: Vec<Authenticator> = provers(session, authenticators, config, Some(action))
        .await?
        .into_iter()
        .filter(|prover| &prover.factor == factor)
        .collect();

    if keys.is_empty() {
        return Err(invalid("proof", NOT_ESTABLISHED));
    }

    let change = change(action, target, name);

    let nonce = laravel::str::random(40);
    let expires_at = unix_now().saturating_add(lifetime(config));

    let (props, state) = if factor.is_key() {
        let required = config
            .webauthn
            .profile(factor)
            .is_some_and(|profile| profile.require_user_verification);
        let allowed: Vec<&Authenticator> = keys.iter().collect();
        let issued = passkeys::request_options(config, &allowed, required)?;

        (
            json!({ "options": issued.browser }),
            json!({ "options": issued.kept }),
        )
    } else {
        (json!([]), json!({}))
    };

    session.put(
        &format!("{OPTIONS}.{}", factor.key()),
        json!({
            "nonce": nonce,
            "state": state,
            "change": change,
            "user": owner(config, user.auth_id().to_i64()?),
            "expires_at": expires_at,
        }),
    );

    Ok(props)
}

/// A challenge taken out of the session and claimed.
struct Issued {
    options: Option<String>,
    change: String,
    user: String,
    expires_at: i64,
}

/// Take the factor's challenge out of the session, and claim it, if it's
/// still good: `None` when there's none, it has expired, or it was claimed
/// before, answered from another copy of the session or by another request
/// at the same time.
async fn pull(session: &Session, factor: &Factor) -> laravel::Result<Option<Issued>> {
    let key = format!("{OPTIONS}.{}", factor.key());
    let issued = session.get::<Value>(&key);
    session.forget(&key);

    let Some(issued) = issued else {
        return Ok(None);
    };
    let (Some(nonce), Some(expires_at)) = (
        issued.get("nonce").and_then(Value::as_str),
        issued.get("expires_at").and_then(Value::as_i64),
    ) else {
        return Ok(None);
    };

    let now = unix_now();

    if expires_at < now {
        return Ok(None);
    }

    let lasts = u64::try_from(expires_at.saturating_sub(now))
        .unwrap_or(0)
        .max(1)
        + 1;
    let claim = format!(
        "keyring:freeze-proof:{}",
        hex::encode(Sha1::digest(nonce.as_bytes()))
    );

    if !cache::add(&claim, true, Duration::from_secs(lasts)).await? {
        return Ok(None);
    }

    Ok(Some(Issued {
        options: issued["state"]["options"].as_str().map(str::to_owned),
        change: issued["change"].as_str().unwrap_or_default().to_owned(),
        user: issued["user"].as_str().unwrap_or_default().to_owned(),
        expires_at,
    }))
}

/// Whether the request proves an established sign-in method for this
/// change, as the PHP package's `FreezeSkips::proves()`: false when it has
/// no `proof`. One that doesn't hold is an error on `proof`: an answer to a
/// challenge issued for anything else, or answered before, a wrong code, or
/// a method that's too new. Each try counts against the factor's rate
/// limits, as a step-up's would.
#[expect(
    clippy::too_many_arguments,
    reason = "verifies proof for a specific action"
)]
pub(crate) async fn proves<U>(
    user: &U,
    session: &Session,
    request: &Request,
    input: &Map<String, Value>,
    action: &str,
    target: &str,
    name: Option<&str>,
    config: &KeyringConfig,
) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let change = change(action, target, name);
    let proof = match input.get("proof") {
        None | Some(Value::Null) => return Ok(false),
        Some(Value::Object(proof)) => proof,
        Some(_) => return Err(invalid("proof", "The proof field must be an array.")),
    };

    let factor = match proof.get("factor") {
        Some(Value::String(factor)) if factor.chars().count() <= 64 => Factor::from_key(factor),
        Some(Value::String(_)) => {
            return Err(invalid(
                "proof.factor",
                "The proof.factor field must not be greater than 64 characters.",
            ));
        }
        None | Some(Value::Null) => {
            return Err(invalid(
                "proof.factor",
                "The proof.factor field is required.",
            ));
        }
        Some(_) => {
            return Err(invalid(
                "proof.factor",
                "The proof.factor field must be a string.",
            ));
        }
    };
    let aimed = match proof.get("authenticator") {
        None => None,
        Some(Value::String(id)) if id.chars().count() <= 255 => Some(id.clone()),
        Some(Value::String(_)) => {
            return Err(invalid(
                "proof.authenticator",
                "The proof.authenticator field must not be greater than 255 characters.",
            ));
        }
        Some(_) => {
            return Err(invalid(
                "proof.authenticator",
                "The proof.authenticator field must be a string.",
            ));
        }
    };
    match proof.get("code") {
        None | Some(Value::String(_)) => {}
        Some(_) => {
            return Err(invalid(
                "proof.code",
                "The proof.code field must be a string.",
            ));
        }
    }
    if let Some(Value::String(code)) = proof.get("code")
        && code.chars().count() > 64
    {
        return Err(invalid(
            "proof.code",
            "The proof.code field must not be greater than 64 characters.",
        ));
    }

    let authenticators = super::load(user, config).await?;
    let keys: Vec<Authenticator> = provers(session, &authenticators, config, Some(action))
        .await?
        .into_iter()
        .filter(|prover| prover.factor == factor)
        .filter(|prover| aimed.as_deref().is_none_or(|aimed| prover.id == aimed))
        .collect();

    // A challenge is spent whatever happens next.
    let issued = pull(session, &factor).await?;

    if keys.is_empty() {
        return Err(invalid("proof", NOT_ESTABLISHED));
    }

    // A key answers the challenge issued for this change, to this account.
    // A code from an app needs none.
    let options = if factor.is_key() {
        match issued {
            Some(issued)
                if issued.change == change
                    && issued.user == owner(config, user.auth_id().to_i64()?) =>
            {
                issued.options.map(|options| (options, issued.expires_at))
            }
            _ => return Err(invalid("proof", INVALID)),
        }
    } else {
        None
    };

    let mut answer: Map<String, Value> = proof.clone();
    answer.remove("factor");
    answer.remove("authenticator");

    let used = crate::login::challenge::check(
        crate::login::challenge::Check {
            user,
            factor: &factor,
            candidates: &keys,
            input: &answer,
            field: "proof",
            options,
            request,
        },
        config,
    )
    .await?;

    if used.is_none() {
        return Err(invalid("proof", INVALID));
    }

    Ok(true)
}
