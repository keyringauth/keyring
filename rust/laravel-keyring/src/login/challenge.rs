//! The challenge step: what a pending login can be asked for next, and
//! checking an answer to it, as the PHP package's `ChallengeController`
//! and verification pipeline do for a sign in that already knows its user.
//! A confirm (step-up) is answered the same way, against its requirement.

use std::net::IpAddr;

use laravel::auth::Authenticatable;
use laravel::crypt::Encrypter;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value};

use super::authenticators::Authenticator;
use super::factor::{Factor, Proof, next_factor};
use super::pending::PendingLogin;
use super::throttle::{self, Account, Throttled};
use super::{Refusal, passkeys, recovery, totp};
use crate::config::KeyringConfig;
use crate::user::IntegerId;

/// The authenticators that would bring the pending login closer to done,
/// in the order they're offered: none once it has proved enough, and none
/// it has already proved. A set of recovery codes with none left proves
/// nothing, and a factor the challenge step can't check isn't offered.
pub(crate) fn options<'a>(
    proved: &[Proof],
    authenticators: &'a [Authenticator],
) -> Vec<&'a Authenticator> {
    let enrolled = enrolled(authenticators);

    if next_factor(proved, &enrolled).is_none() {
        return Vec::new();
    }

    let used = |authenticator: &Authenticator| {
        proved.iter().any(|proof| {
            proof.authenticator.as_deref().unwrap_or(proof.factor.key()) == authenticator.id
        })
    };

    authenticators
        .iter()
        .filter(|authenticator| !used(authenticator))
        .filter(|authenticator| authenticator.factor.answers_challenges() && authenticator.usable())
        .collect()
}

/// The factors the user has that prove anything.
fn enrolled(authenticators: &[Authenticator]) -> Vec<Factor> {
    authenticators
        .iter()
        .filter(|authenticator| authenticator.usable())
        .map(|authenticator| authenticator.factor.clone())
        .collect()
}

/// The option of `factor` with the ID given, or the one the page last
/// showed. Without a match, showing a page falls back to the first of the
/// factor's, but checking an answer only falls back when there's no doubt
/// which one is meant (`strict`).
pub(crate) fn pick<'a>(
    options: &[&'a Authenticator],
    factor: &Factor,
    id: Option<&str>,
    strict: bool,
) -> Option<&'a Authenticator> {
    let candidates: Vec<&Authenticator> = options
        .iter()
        .copied()
        .filter(|option| &option.factor == factor)
        .collect();

    id.and_then(|id| candidates.iter().copied().find(|option| option.id == id))
        .or_else(|| {
            (!strict || candidates.len() == 1)
                .then(|| candidates.first().copied())
                .flatten()
        })
}

/// How an answer at the challenge step went.
#[derive(Debug)]
pub(crate) enum Answered {
    /// Proved, and that's enough to sign in.
    Complete,
    /// Proved, and the policy asks for more.
    Challenge,
    /// Wrong, or aimed at no authenticator: answered like a wrong code.
    Failed,
    /// A rate limit refused it, and says so.
    Refused(Refusal),
}

/// What an answer is checked with.
pub(crate) struct Answer<'a, U> {
    pub user: &'a U,
    pub factor: &'a Factor,
    /// The authenticator the request names, if it names one.
    pub aimed: Option<&'a str>,
    pub input: &'a Map<String, Value>,
    pub ip: IpAddr,
    pub encrypter: &'a Encrypter,
    /// Whether the browser is one the account has signed in from, which
    /// counts apart under the rate limits.
    pub known: bool,
}

/// Check an answer for the pending login, under the factor's rate limits,
/// and note it on the pending login if it's right. The caller saves the
/// pending login or completes the sign in, by what's returned.
pub(crate) async fn answer<U>(
    pending: &mut PendingLogin,
    authenticators: &[Authenticator],
    answer: Answer<'_, U>,
    config: &KeyringConfig,
) -> laravel::Result<Answered>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Answer {
        user,
        factor,
        aimed,
        input,
        ip,
        encrypter,
        known,
    } = answer;

    // Out of guesses, nothing can finish it. Failing it here rather than
    // refusing keeps the account's counts counting.
    let options = pending.options(authenticators, config);
    let authenticator = if pending.exhausted {
        None
    } else {
        pick(
            &options,
            factor,
            aimed.or_else(|| pending.presented(factor)),
            true,
        )
    };

    let account = Account {
        kind: config.authenticatable_type.clone(),
        id: user.auth_id().to_i64()?,
    };
    let cleared = throttle::cleared(&account.key()).await?;
    let limits = throttle::challenge_limits(
        &config.limits,
        factor,
        ip,
        &account,
        authenticator.map(|authenticator| authenticator.id.as_str()),
        known,
        &cleared,
    );

    let outcome = throttle::run(limits, &config.limits, async || {
        if *factor == Factor::Passkey {
            return passkey(pending, authenticator, authenticators, input, config).await;
        }

        // Inside the limits, as the PHP package validates in the pipeline: an
        // answer that doesn't validate is counted, but not as a failure in a
        // row.
        let proof = validated(factor, input)?;

        let Some(authenticator) = authenticator else {
            return Ok(None);
        };

        let right = match &authenticator.factor {
            Factor::Totp => totp::verify(authenticator, proof, config.totp_window).await?,
            Factor::Recovery => recovery::verify(authenticator, proof, encrypter).await?,
            Factor::Password => match user.auth_password() {
                Some(hash) => laravel::hash::check(proof, hash.as_str()).await,
                None => false,
            },
            // Checked above, or never offered: see `answers_challenges()`.
            Factor::Passkey | Factor::Other(_) => false,
        };

        Ok(right.then_some((authenticator, false)))
    })
    .await?;

    let (authenticator, user_verified) = match outcome {
        Throttled::Verified(verified) => verified,
        Throttled::Failed => return Ok(Answered::Failed),
        Throttled::LockedOut(retry_after) => {
            return Ok(Answered::Refused(Refusal::locked_out_of(
                factor,
                retry_after,
                config,
            )));
        }
    };

    let proof = if authenticator.is_virtual() {
        Proof::new(authenticator.factor.clone())
    } else {
        Proof::by(authenticator.factor.clone(), authenticator.id.clone())
    };
    pending.record(Proof {
        user_verified,
        ..proof
    });

    Ok(if pending.complete(authenticators) {
        Answered::Complete
    } else {
        Answered::Challenge
    })
}

/// Check a passkey's answer, as the PHP package's `WebAuthn::verify()` does
/// at the challenge step: against the options the challenge page kept in
/// the pending login, which are taken out of it and used up on the server
/// before the answer is looked at, so a failure can't be tried again.
/// Options from a sign in with a passkey alone never count here.
///
/// The browser may answer with any of the user's passkeys, not just the one
/// the page showed. Returns the one that answered, and whether it verified
/// the user.
async fn passkey<'a>(
    pending: &mut PendingLogin,
    shown: Option<&'a Authenticator>,
    authenticators: &'a [Authenticator],
    input: &Map<String, Value>,
    config: &KeyringConfig,
) -> laravel::Result<Option<(&'a Authenticator, bool)>> {
    let answer = passkeys::Answer::parse(credential(input)?);

    let Some(shown) = shown else {
        return Ok(None);
    };

    let kept = pending
        .state
        .remove(Factor::Passkey.key())
        .and_then(|state| state.get("options")?.as_str().map(str::to_owned));
    let options = match kept {
        Some(kept) => passkeys::once(&kept, pending.expires_at, super::unix_now()).await?,
        None => None,
    };

    let Some(answer) = answer else {
        return Ok(None);
    };
    let id = Some(answer.credential_id());
    let answered = if shown.credential_id == id {
        Some(shown)
    } else {
        authenticators.iter().find(|authenticator| {
            authenticator.factor == Factor::Passkey && authenticator.credential_id == id
        })
    };

    let (Some(options), Some(answered)) = (options, answered) else {
        return Ok(None);
    };

    Ok(passkeys::verify(config, answered, &answer, &options)
        .await?
        .map(|asserted| (answered, asserted.user_verified)))
}

/// A passkey's answer, as its rule takes it: required, as the JSON a
/// browser gives or that JSON as a string.
pub(crate) fn credential(input: &Map<String, Value>) -> laravel::Result<&Value> {
    let field = Factor::Passkey.error_key();
    let required = || -> laravel::Error {
        InvalidInput::new()
            .with(field, format!("The {field} field is required."))
            .into()
    };

    match input.get(field) {
        None | Some(Value::Null) => Err(required()),
        Some(Value::String(value)) if value.trim().is_empty() => Err(required()),
        Some(Value::Array(value)) if value.is_empty() => Err(required()),
        Some(Value::Object(value)) if value.is_empty() => Err(required()),
        Some(value) => Ok(value),
    }
}

/// The factor's field, as its rules take it: required text, no longer
/// than the factor allows.
fn validated<'a>(factor: &Factor, input: &'a Map<String, Value>) -> laravel::Result<&'a str> {
    let field = factor.error_key();
    let invalid =
        |message: String| -> laravel::Error { InvalidInput::new().with(field, message).into() };

    match input.get(field) {
        None | Some(Value::Null) => Err(invalid(format!("The {field} field is required."))),
        Some(Value::String(value)) if value.trim().is_empty() => {
            Err(invalid(format!("The {field} field is required.")))
        }
        Some(Value::String(value))
            if factor
                .max_input()
                .is_some_and(|max| value.chars().count() > max) =>
        {
            Err(invalid(format!(
                "The {field} field must not be greater than {} characters.",
                factor.max_input().unwrap_or_default()
            )))
        }
        Some(Value::String(value)) => Ok(value),
        Some(_) => Err(invalid(format!("The {field} field must be a string."))),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    fn authenticator(id: &str, factor: Factor, secret: Option<&str>) -> Authenticator {
        Authenticator {
            id: id.into(),
            factor,
            name: id.into(),
            is_default: false,
            secret: secret.map(str::to_owned),
            meta: Map::new(),
            credential_id: None,
            transports: Vec::new(),
        }
    }

    fn keyring() -> Vec<Authenticator> {
        vec![
            authenticator("app", Factor::Totp, Some("SECRET")),
            authenticator("password", Factor::Password, None),
            authenticator("codes", Factor::Recovery, Some(r#"["a","b"]"#)),
        ]
    }

    fn ids(options: &[&Authenticator]) -> Vec<String> {
        options.iter().map(|option| option.id.clone()).collect()
    }

    #[test]
    fn after_the_password_the_second_factors_are_offered() {
        let keyring = keyring();

        assert_eq!(
            ids(&options(&[Proof::new(Factor::Password)], &keyring)),
            ["app", "codes"]
        );
    }

    #[test]
    fn nothing_is_offered_once_enough_is_proved() {
        let keyring = keyring();
        let proved = [Proof::new(Factor::Password), Proof::by(Factor::Totp, "app")];

        assert!(options(&proved, &keyring).is_empty());
    }

    #[test]
    fn used_up_recovery_codes_and_unknown_factors_arent_offered() {
        let mut keyring = keyring();
        keyring[2].secret = Some("[]".into());
        keyring.push(authenticator("key", Factor::Passkey, None));
        keyring.push(authenticator("phone", Factor::from_key("sms"), None));

        assert_eq!(
            ids(&options(&[Proof::new(Factor::Password)], &keyring)),
            ["app", "key"]
        );
    }

    #[test]
    fn a_passkeys_answer_is_required() {
        let input = |value: Value| json!({ "credential": value }).as_object().cloned().unwrap();

        assert!(credential(&input(json!({ "id": "x" }))).is_ok());
        assert!(credential(&input(json!("{\"id\":\"x\"}"))).is_ok());
        assert!(credential(&input(json!({}))).is_err());
        assert!(credential(&input(json!(""))).is_err());
        assert!(credential(&Map::new()).is_err());
    }

    #[test]
    fn an_answer_goes_to_the_one_it_names_or_the_only_one_of_its_factor() {
        let mut keyring = keyring();
        keyring.push(authenticator("phone", Factor::Totp, Some("OTHER")));
        let proved = [Proof::new(Factor::Password)];
        let offered = options(&proved, &keyring);

        assert_eq!(
            pick(&offered, &Factor::Totp, Some("phone"), true)
                .unwrap()
                .id,
            "phone"
        );
        assert!(pick(&offered, &Factor::Totp, None, true).is_none());
        assert_eq!(
            pick(&offered, &Factor::Totp, None, false).unwrap().id,
            "app"
        );
        assert_eq!(
            pick(&offered, &Factor::Recovery, None, true).unwrap().id,
            "codes"
        );
        assert!(pick(&offered, &Factor::Password, None, false).is_none());
    }

    #[test]
    fn an_answer_is_required_text_no_longer_than_its_factor_takes() {
        let input = |value: Value| json!({ "code": value }).as_object().cloned().unwrap();

        assert_eq!(
            validated(&Factor::Totp, &input(json!("123 456"))).unwrap(),
            "123 456"
        );
        assert!(validated(&Factor::Totp, &input(json!(""))).is_err());
        assert!(validated(&Factor::Totp, &input(json!(123_456))).is_err());
        assert!(validated(&Factor::Totp, &input(json!("1".repeat(17)))).is_err());
        assert!(validated(&Factor::Recovery, &input(json!("1".repeat(64)))).is_ok());
        assert!(validated(&Factor::Totp, &Map::new()).is_err());

        let password = json!({ "password": "x".repeat(1_000) });
        assert!(validated(&Factor::Password, password.as_object().unwrap()).is_ok());
    }
}
