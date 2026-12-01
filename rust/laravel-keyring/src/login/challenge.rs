//! The challenge step: checking an answer for an attempt, as the PHP
//! package's `ChallengeController` and verification pipeline do for a sign
//! in that already knows its user, and for a confirm (step-up). What either
//! can be asked for next is its requirement's to say.

use std::net::IpAddr;

use laravel::auth::Authenticatable;
use laravel::crypt::Encrypter;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value};

use super::attempts::Attempt;
use super::authenticators::Authenticator;
use super::factor::{Factor, Proof};
use super::passkeys::Checked;
use super::throttle::{self, Throttled};
use super::{Refusal, passkeys, recovery, totp};
use crate::account::Account;
use crate::config::KeyringConfig;
use crate::events;
use crate::user::IntegerId;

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
    pub request: &'a laravel::http::Request,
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
    /// Who an identity provider's callback vouched for, for a single
    /// sign-on link confirming a step-up. Its proof comes with the
    /// callback, never in the input.
    pub identity: Option<&'a crate::sso::Identity>,
    /// Whether a right answer runs through the steps after the proof (see
    /// [`crate::pipeline`]): every verification does, but not a factor
    /// checked inside a request that does something else ([`check`]), as
    /// the PHP package's `FactorCheck` checks it alone.
    pub steps: bool,
}

/// Check an answer for the attempt, under the factor's rate limits, and
/// note it on the attempt if it's right. The caller saves the attempt or
/// completes it, by what's returned.
pub(crate) async fn answer<U>(
    attempt: &mut Attempt,
    authenticators: &[Authenticator],
    answer: Answer<'_, U>,
    config: &KeyringConfig,
) -> laravel::Result<Answered>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Answer {
        request,
        user,
        factor,
        aimed,
        input,
        ip,
        encrypter,
        known,
        identity,
        steps,
    } = answer;

    // Out of guesses, nothing can finish it. Failing it here rather than
    // refusing keeps the account's counts counting.
    let options = attempt.options(authenticators, config);
    let authenticator = if attempt.exhausted {
        None
    } else {
        pick(
            &options,
            factor,
            aimed.or_else(|| attempt.presented(factor)),
            true,
        )
    };

    let account = Account::of(user, config)?;
    let cleared = throttle::cleared(&account.key()).await?;
    // A code factor of the application's own may have limits of its own.
    let settings = crate::codes::limits_for(factor, config);
    let limits = throttle::challenge_limits(
        &settings,
        factor,
        ip,
        &account,
        authenticator.map(|authenticator| authenticator.id.as_str()),
        known,
        &cleared,
    );

    let purpose = attempt.purpose;
    let before = events::Attempt::of(purpose, &attempt.verifications);
    let shown = authenticator.map(events::Authenticator::from);

    events::dispatch(events::Attempting {
        factor: factor.key().to_owned(),
        purpose: purpose.into(),
    })
    .await?;

    // A passkey that answered with a count that didn't go up, noted as the
    // answer is checked and said once the failure is counted.
    let cloned: std::sync::Mutex<Option<events::Authenticator>> = std::sync::Mutex::default();

    // A code factor's guesses that ran out as its answer was checked: the
    // sign in has to start again.
    let exhausted = std::sync::atomic::AtomicBool::new(false);
    let (attempt_id, attempt_expires_at) = (attempt.id.clone(), attempt.expires_at);
    let user_id = attempt.user_id;
    // What a single sign-on link proved, which its callback says rather
    // than its factor.
    let sso_proof: std::sync::Mutex<Option<Proof>> = std::sync::Mutex::default();

    // A right answer the steps after it refused (a risk lock placed since
    // the first factor, or a step of the application's own), which fails
    // without being a wrong answer.
    let risk_locked = std::sync::atomic::AtomicBool::new(false);
    let lock = AfterProof {
        request,
        factor,
        before: &before,
        seen: crate::policy::Attempt::of_stored(attempt, &account, config).await?,
        stored: attempt.requirement.clone(),
        user,
        authenticators,
        config,
        refused: &risk_locked,
        steps,
        passed: std::sync::Mutex::default(),
    };

    let outcome = throttle::run(
        limits,
        &settings,
        factor,
        async || {
            // A test may decide the answer itself (see `testing::fake`), for
            // the authenticator the answer is for, without looking at it.
            // A check inside another request is always real.
            if steps && let Some(passes) = crate::faked::decision(factor.key()).await {
                let Some(authenticator) = authenticator else {
                    return Ok(None);
                };
                crate::faked::record(factor.key(), passes).await;

                return lock
                    .unless_refused(passes.then_some((authenticator, None)), None)
                    .await;
            }

            let checked: laravel::Result<Option<(&Authenticator, Option<passkeys::Asserted>)>> =
                async {
                    // Who the provider vouched for, which has to be the link's
                    // account, from a confirm started for this user and this link,
                    // as the PHP package's `SingleSignOn::verify()` checks. It has no
                    // rules: there's nothing in the input to check.
                    if *factor == Factor::Sso {
                        let (Some(identity), Some(authenticator)) = (identity, authenticator)
                        else {
                            return Ok(None);
                        };
                        let credential =
                            crate::sso::credential_id(&identity.issuer, &identity.subject);

                        if authenticator.credential_id.as_deref() != Some(credential.as_str()) {
                            return Ok(None);
                        }

                        let proof = if purpose == super::Purpose::Confirm {
                            if !crate::sso::flow::confirmed_by(
                                config,
                                identity,
                                user_id,
                                authenticator,
                            ) {
                                return Ok(None);
                            }

                            crate::sso::flow::proved_by_confirm(config, authenticator, identity)
                        } else {
                            crate::sso::flow::proved_by(config, authenticator, identity)
                        };

                        crate::sso::flow::bring_up_to_date(config, authenticator, identity, true)
                            .await?;

                        events::dispatch(events::ProviderIdentityAccepted {
                            user: user.clone(),
                            authenticator: events::Authenticator::from(authenticator),
                            identity: identity.clone(),
                            purpose: events::Purpose::from(purpose).key().to_owned(),
                        })
                        .await?;

                        *sso_proof
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner) =
                            Some(proof.clone());

                        return lock
                            .unless_refused(Some((authenticator, None)), Some(proof))
                            .await;
                    }

                    // A first factor of the application's own checks its own proof,
                    // and validates its own fields, inside the limits, as the PHP
                    // package's pipeline runs `verify()`. One whose proof is who
                    // its `identify()` found has nothing to check here.
                    if let Factor::Primary(key) = factor {
                        let Some(authenticator) = authenticator else {
                            return Ok(None);
                        };
                        let right = match crate::primary::find::<U>(key).await? {
                            Some(registered) if factor.answers_challenges() => {
                                registered
                                    .factor
                                    .verify(
                                        user,
                                        &crate::primary::Authenticator::from(authenticator),
                                        request,
                                        input,
                                    )
                                    .await?
                            }
                            _ => false,
                        };

                        if right && !authenticator.is_virtual() {
                            super::authenticators::mark_used(authenticator).await?;
                        }

                        return lock
                            .unless_refused(right.then_some((authenticator, None)), None)
                            .await;
                    }

                    if factor.is_key() {
                        let checked = key(
                            attempt,
                            factor,
                            authenticator,
                            authenticators,
                            input,
                            config,
                        )
                        .await?;

                        let answered = match checked {
                            Some((answered, Checked::Right(asserted))) => {
                                Some((answered, Some(asserted)))
                            }
                            Some((answered, Checked::Cloned)) => {
                                *cloned
                                    .lock()
                                    .unwrap_or_else(std::sync::PoisonError::into_inner) =
                                    Some(events::Authenticator::from(answered));

                                None
                            }
                            _ => None,
                        };

                        return lock.unless_refused(answered, None).await;
                    }

                    // Inside the limits, as the PHP package validates in the pipeline: an
                    // answer that doesn't validate is counted, but not as a failure in a
                    // row.
                    let proof = validated(factor, input)?;

                    let Some(authenticator) = authenticator else {
                        return Ok(None);
                    };

                    let right = match &authenticator.factor {
                        Factor::Totp => {
                            totp::verify(authenticator, proof, config.totp_window).await?
                        }
                        Factor::Recovery => {
                            let used = recovery::verify(authenticator, proof, encrypter).await?;

                            if let Some(remaining) = used {
                                events::dispatch(events::RecoveryCodeUsed {
                                    user: user.clone(),
                                    authenticator: events::Authenticator::from(authenticator),
                                    remaining,
                                })
                                .await?;
                            }

                            used.is_some()
                        }
                        Factor::Password => match user.auth_password() {
                            Some(hash) => {
                                let proof = crate::passwords::rules::for_verifying(
                                    proof,
                                    Some(hash.as_str()),
                                );

                                laravel::hash::check(proof, hash.as_str()).await
                            }
                            None => false,
                        },
                        Factor::EmailCode | Factor::Code(_) => {
                            let Some(settings) =
                                crate::codes::settings(&authenticator.factor, config)
                            else {
                                return Ok(None);
                            };
                            let (valid, out_of_guesses) = crate::codes::verify(
                                &attempt_id,
                                attempt_expires_at,
                                authenticator,
                                proof,
                                &settings,
                                encrypter,
                            )
                            .await?;

                            if out_of_guesses {
                                exhausted.store(true, std::sync::atomic::Ordering::Relaxed);
                            }

                            if valid {
                                super::authenticators::mark_used(authenticator).await?;
                            }

                            valid
                        }
                        // Checked above, or never offered: see `answers_challenges()`.
                        Factor::Passkey
                        | Factor::SecurityKey
                        | Factor::Sso
                        | Factor::Primary(_)
                        | Factor::Other(_) => false,
                    };

                    lock.unless_refused(right.then_some((authenticator, None)), None)
                        .await
                }
                .await;

            // Noted for a test's fake once the answer was looked at, right
            // even when a step after the proof refused it.
            if steps
                && authenticator.is_some()
                && let Ok(answered) = &checked
            {
                let right =
                    answered.is_some() || risk_locked.load(std::sync::atomic::Ordering::Relaxed);
                crate::faked::record(factor.key(), right).await;
            }

            checked
        },
        // A wrong answer, once it's counted: a suspected clone first, as the
        // PHP package dispatches it while checking the answer.
        async || {
            if risk_locked.load(std::sync::atomic::Ordering::Relaxed) {
                return Ok(());
            }

            let suspected = cloned
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .take();

            if let Some(authenticator) = suspected {
                events::dispatch(events::CloneSuspected {
                    user: user.clone(),
                    authenticator,
                })
                .await?;
            }

            events::dispatch(events::FactorFailed {
                attempt: Some(before.clone()),
                user: Some(user.clone()),
                authenticator: shown.clone(),
                factor: factor.key().to_owned(),
                username: None,
            })
            .await
        },
        // A factor that can start a sign in is refused for the account until
        // its limits are cleared, and the user is told, as after a password.
        async || {
            if !factor.starts_sign_in() {
                return Ok(());
            }

            events::dispatch(events::AccountLocked {
                user: user.clone(),
                factor: factor.key().to_owned(),
            })
            .await
        },
    )
    .await?;

    if exhausted.load(std::sync::atomic::Ordering::Relaxed) {
        attempt.exhausted = true;
    }

    let (authenticator, asserted) = match outcome {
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

    let proof = sso_proof
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take()
        .unwrap_or_else(|| super::keyring::verified(authenticator, asserted, config));
    attempt.record(proof.clone());

    // What the steps after the proof made of it: the policy asked again
    // with this answer among what's proved, as the PHP package's
    // `DetermineRequirement` runs after `VerifyFactor`. A confirm keeps the
    // requirement it was started with.
    let passed = lock
        .passed
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
        .take();
    if let Some((seen, requirement)) = passed {
        if purpose == super::Purpose::Login {
            if let Some(requirement) = requirement {
                attempt.requirement = requirement;
            }
            attempt.risk = seen.risk.as_ref().map(|risk| risk.findings.clone());
            attempt.step_up = seen.step_up;
        }
        attempt.device_resolved = seen.device_resolved();
        attempt.device = seen.device_id().map(str::to_owned);
    }

    events::dispatch(events::FactorVerified {
        user: user.clone(),
        attempt: events::Attempt::of(purpose, &attempt.verifications),
        authenticator: events::Authenticator::from(authenticator),
        verification: events::Verification::from(attempt.verifications.last().unwrap_or(&proof)),
    })
    .await?;

    Ok(if attempt.complete() {
        Answered::Complete
    } else {
        Answered::Challenge
    })
}

/// The steps after a right answer, as the PHP package's pipeline runs them
/// after `VerifyFactor` on every answer (see [`crate::pipeline`]): a risk
/// lock placed since the first factor, or a step of the application's own,
/// refuses it as a wrong answer would be, without saying it failed, and the
/// policy is asked again with the answer among what's proved.
struct AfterProof<'a, U> {
    request: &'a laravel::http::Request,
    factor: &'a Factor,
    before: &'a events::Attempt,
    /// The attempt as the policy sees it, before this answer.
    seen: crate::policy::Attempt,
    /// The requirement the attempt was started with, which a confirm keeps.
    stored: crate::Requirement,
    user: &'a U,
    authenticators: &'a [Authenticator],
    config: &'a KeyringConfig,
    refused: &'a std::sync::atomic::AtomicBool,
    /// Whether the steps run at all: see [`Answer::steps`].
    steps: bool,
    /// What the steps left: the attempt, and the requirement they decided.
    #[allow(clippy::type_complexity)]
    passed: std::sync::Mutex<Option<(crate::policy::Attempt, Option<crate::Requirement>)>>,
}

impl<U> AfterProof<'_, U>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    /// The answer, or `None` for one the steps refuse, which still says the
    /// factor was right (`FactorVerified`), as the PHP package's pipeline
    /// does before the step that refuses it. `proved` is what a single
    /// sign-on link proved, which its callback says rather than the factor.
    async fn unless_refused<'b>(
        &self,
        answered: Option<(&'b Authenticator, Option<super::passkeys::Asserted>)>,
        proved: Option<Proof>,
    ) -> laravel::Result<Option<(&'b Authenticator, Option<super::passkeys::Asserted>)>> {
        let Some((authenticator, asserted)) = answered else {
            return Ok(None);
        };

        if !self.steps {
            return Ok(Some((authenticator, asserted)));
        }

        let proof = proved
            .unwrap_or_else(|| super::keyring::verified(authenticator, asserted, self.config))
            .proved_now();
        let mut seen = self.seen.clone();
        seen.verifications.push(events::Verification::from(&proof));

        let context =
            crate::pipeline::Context::new(self.request, self.factor.key(), false, seen, self.user)?;
        let ran = crate::pipeline::run(
            context,
            self.user,
            self.authenticators,
            Some(&self.stored),
            self.config,
            None,
        )
        .await?;

        if let Some(context) = ran {
            *self
                .passed
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                Some((context.attempt, context.requirement));

            return Ok(Some((authenticator, asserted)));
        }

        let mut proved = self.before.verifications.clone();
        proved.push(events::Verification::from(&proof));

        events::dispatch(events::FactorVerified {
            user: self.user.clone(),
            attempt: events::Attempt {
                purpose: self.before.purpose,
                verifications: proved,
            },
            authenticator: events::Authenticator::from(authenticator),
            verification: events::Verification::from(&proof),
        })
        .await?;

        self.refused
            .store(true, std::sync::atomic::Ordering::Relaxed);

        Ok(None)
    }
}

/// Check a passkey's answer, as the PHP package's `WebAuthn::verify()` does
/// at the challenge step: against the options the challenge page kept in
/// the attempt, which are taken out of it and used up on the server
/// before the answer is looked at, so a failure can't be tried again.
/// Options from a sign in with a passkey alone never count here.
///
/// The browser may answer with any of the user's passkeys, not just the one
/// the page showed. Returns the one that answered, and how checking it went.
async fn key<'a>(
    attempt: &mut Attempt,
    factor: &Factor,
    shown: Option<&'a Authenticator>,
    authenticators: &'a [Authenticator],
    input: &Map<String, Value>,
    config: &KeyringConfig,
) -> laravel::Result<Option<(&'a Authenticator, Checked)>> {
    let answer = passkeys::Answer::parse(credential(input)?);

    let Some(shown) = shown else {
        return Ok(None);
    };

    let kept = attempt
        .state
        .remove(factor.key())
        .and_then(|state| state.get("options")?.as_str().map(str::to_owned));
    let options = match kept {
        Some(kept) => passkeys::once(&kept, attempt.expires_at, super::unix_now()).await?,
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
            &authenticator.factor == factor && authenticator.credential_id == id
        })
    };

    let (Some(options), Some(answered)) = (options, answered) else {
        return Ok(None);
    };

    Ok(Some((
        answered,
        passkeys::verify(config, answered, &answer, &options).await?,
    )))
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

/// One factor checked inside a request that does something else, as the
/// PHP package's `FactorCheck`: the password that adds a first second
/// factor or removes the last one, or the key that makes a change while the
/// account is frozen. It runs under the factor's rate limits, and a failure
/// counts and goes on record, as a step-up's would.
pub(crate) struct Check<'a, U> {
    pub user: &'a U,
    pub factor: &'a Factor,
    /// The authenticators that may answer, the one the factor is shown
    /// first.
    pub candidates: &'a [Authenticator],
    /// What the factor reads its answer from.
    pub input: &'a Map<String, Value>,
    /// Where a refusal by the rate limits is reported.
    pub field: &'a str,
    /// A key's options, as they were kept, and when they stop being good.
    pub options: Option<(String, i64)>,
    pub request: &'a laravel::http::Request,
}

/// The authenticator, of the candidates, that the input proves, or `None`
/// when it proves none of them. A refusal by the rate limits is an error on
/// the check's field, answered as a sign in's would be.
pub(crate) async fn check<U>(
    check: Check<'_, U>,
    config: &KeyringConfig,
) -> laravel::Result<Option<Authenticator>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Check {
        user,
        factor,
        candidates,
        input,
        field,
        options,
        request,
    } = check;
    let now = super::unix_now();

    // One factor, and nothing it builds on: the shown candidate is the one
    // to check, as the PHP package's check verifies it.
    let mut attempt = Attempt::start(
        super::Purpose::Confirm,
        user,
        super::Requirement::aal1(),
        Vec::new(),
        config,
        now,
    )?;

    if let Some((options, expires_at)) = options {
        attempt.state.insert(
            factor.key().to_owned(),
            serde_json::json!({ "options": options }),
        );
        attempt.expires_at = expires_at;
    }

    let account = Account::of(user, config)?;
    let device = crate::devices::token(request, config);
    let known = super::known_browser(device.as_deref(), Some(&account)).await?;

    let answered = answer(
        &mut attempt,
        candidates,
        Answer {
            user,
            request,
            factor,
            aimed: candidates.first().map(|candidate| candidate.id.as_str()),
            input,
            ip: request.ip(),
            encrypter: request.encrypter()?,
            known,
            identity: None,
            steps: false,
        },
        config,
    )
    .await?;

    match answered {
        Answered::Complete | Answered::Challenge => {
            let proved = attempt
                .verifications
                .last()
                .map(|proof| proof.authenticator.as_deref().unwrap_or(proof.factor.key()));

            Ok(candidates
                .iter()
                .find(|candidate| Some(candidate.id.as_str()) == proved)
                .cloned())
        }
        Answered::Failed => Ok(None),
        Answered::Refused(refusal) => Err(crate::http::invalid(
            refusal.status(),
            InvalidInput::new().with(field, refusal.message()),
        )),
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;
    use crate::login::{Proof, Requirement};

    /// What a sign in that proved `proved` is offered next.
    fn options<'a>(proved: &[Proof], keyring: &'a [Authenticator]) -> Vec<&'a Authenticator> {
        let config = KeyringConfig::default();

        Requirement::sign_in(keyring, &config).options(
            proved,
            keyring,
            &config,
            crate::login::Purpose::Login,
        )
    }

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
            created_at: None,
            last_used_at: None,
            attestation: None,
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
