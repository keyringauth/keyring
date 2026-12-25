//! Adding, renaming, choosing the default and removing authenticators, one
//! set of routes for every factor, as the PHP package's
//! `AuthenticatorController` has them under `/user/authenticators`.

use laravel::auth::{Authenticatable, Authenticated, UserProvider};
use laravel::container::Inject;
use laravel::http::{IntoResponse, Json, Request, Response, StatusCode};
use laravel::notification::ReceivesMail;
use laravel::rate_limit::{self, Limit};
use laravel::session::Session;
use laravel::validation::InvalidInput;
use serde_json::{Map, Value, json};

use super::{config, iso8601};
use crate::account::Account;
use crate::changes::{self, Freeze, Refused, invalid, skips};
use crate::config::KeyringConfig;
use crate::enrollment::{self, Enrollment};
use crate::events;
use crate::login::authenticators::Authenticator;
use crate::login::{Factor, SignInRecord, keyring, unix_now};
use crate::sessions;
use crate::user::IntegerId;

/// The route parameter that names the authenticator to rename or remove:
/// the PHP package's `{authenticator}`. Laravel for Rust's router takes one
/// parameter name at each place in a path, so these routes share the
/// enrolling routes' `{factor}`.
const AUTHENTICATOR: &str = "factor";

/// On an enrollment begun with a proof that let it past the freeze.
pub(super) const PROVED: &str = "keyring.freeze_skipped";

/// On an enrollment begun with the password, where adding it takes one. A
/// link to an identity provider, which its callback finishes, reads it
/// there.
pub(super) const PASSWORD_CONFIRMED: &str = "keyring.password_confirmed";

/// The request's fields.
fn input(request: &Request) -> Map<String, Value> {
    request.parse::<Map<String, Value>>().unwrap_or_default()
}

/// A status answer, as the PHP package's `StatusResponse`: the status, its
/// message, and what goes with it for JSON, and for a browser, back with
/// the status flashed, and what goes with it for [`result`](super::result).
fn status(request: &Request, status: &str, data: Value) -> laravel::Result<Response> {
    let data = match data {
        Value::Object(data) => data,
        _ => Map::new(),
    };

    super::answer_status(request, status, None, data)
}

/// A freeze, as the PHP package's `SignInChangesFrozen` answers a JSON
/// client: a `422` on `authenticator` saying how long is left, with why,
/// until when, and which factors could make the change now.
pub(super) fn frozen(
    request: &Request,
    field: &str,
    freeze: &Freeze,
    skip: &[String],
) -> laravel::Result<Response> {
    let message = freeze.message();

    // A browser goes back with the error, as any refused form does.
    if !super::wants_json(request) {
        return Err(InvalidInput::new().with(field, message).into());
    }

    Ok(Response::new(Json(json!({
        "message": message,
        "errors": { field: [message] },
        "frozen": {
            "reason": freeze.reason,
            "until": iso8601(freeze.until),
            "skip": skip,
        },
    })))
    .with_status(StatusCode::UNPROCESSABLE_ENTITY))
}

/// A refused change as its answer: a freeze with the factors that could
/// prove it now, anything else as it is.
async fn refused<U>(
    request: &Request,
    refused: Refused,
    user: &U,
    session: &Session,
    config: &KeyringConfig,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    match refused {
        Refused::Frozen(freeze, provable) => {
            let skip = if provable {
                let all = changes::load(user, config).await?;
                skips::factors(session, &all, config).await?
            } else {
                Vec::new()
            };

            frozen(request, "authenticator", &freeze, &skip)
        }
        Refused::Error(error) | Refused::AfterSaved(_, error) => Err(error),
    }
}

/// The PHP package's `keyring` limiter, as its `keyring.throttle` runs it:
/// `limits.forms` (six) a minute for the user, counted after the session
/// middleware and the fresh check.
async fn limit_forms<U>(user: &U, route: &str, config: &KeyringConfig) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some(limit) = config.limits.forms.filter(|limit| *limit > 0) else {
        return Ok(());
    };
    let limit = Limit::per_minute(limit);
    let key = format!("keyring|{}", Account::of(user, config)?.key());

    if let Err(refused) = rate_limit::check(&key, limit).await? {
        events::dispatch(events::RateLimited {
            user: Some(user.clone()),
            limiter: "keyring".to_owned(),
            route: Some(route.to_owned()),
            retry_after: super::retry_after(&refused),
        })
        .await?;

        return Err(super::throttled(refused));
    }

    rate_limit::hit(&key, limit).await?;

    Ok(())
}

/// The factor to enroll. Until the email address is proven, the account
/// may belong to someone who registered it first, so a user type that
/// derives `MustVerifyEmail` has to have verified it, unless the
/// application said who may with `allow_enrollment_when()`.
async fn enrollable<U>(
    user: &U,
    request: &Request,
    config: &KeyringConfig,
) -> laravel::Result<Factor>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let key = request.route("factor").unwrap_or_default().to_owned();

    if !enrollment::allowed(user, config).await? {
        changes::refuse_enrollment(user, &Factor::from_key(&key), "not_allowed").await?;

        return Err(laravel::abort_with(
            403,
            "Please verify your email address before adding a sign-in method.",
        ));
    }

    let factor = Factor::from_key(&key);

    if enrollment::enrollable(&factor, config) {
        Ok(factor)
    } else {
        Err(laravel::abort(404))
    }
}

/// `sign_out_others`, as Laravel's `boolean()` reads it.
fn sign_out_others(input: &Map<String, Value>) -> bool {
    input
        .get("sign_out_others")
        .and_then(enrollment::boolean)
        .unwrap_or(false)
}

/// A field that's text when it's there, as `nullable|string` takes it.
fn optional_text<'a>(
    input: &'a Map<String, Value>,
    field: &str,
) -> laravel::Result<Option<&'a str>> {
    match input.get(field) {
        None | Some(Value::Null) => Ok(None),
        Some(Value::String(value)) => Ok(Some(value)),
        Some(_) => Err(invalid(
            field,
            &format!("The {field} field must be a string."),
        )),
    }
}

/// `POST /user/authenticators/{factor}`: begin enrolling, and answer what
/// the user needs to see. Everything that could stop the confirm is asked
/// for here, so the user isn't shown a code or a QR code that can't be
/// saved: the password, when the account has no established second factor
/// yet, and a proof of an established method, when it would replace one
/// while the account is frozen.
pub(super) async fn store<P>(
    user: Authenticated<P::User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let user = user.0;

    let factor = enrollable(&user, &request, &config).await?;
    let input = input(&request);

    // A name given now is kept for the confirm. Anything that isn't text is
    // left out of it.
    if let Some(Value::String(name)) = input.get("name")
        && name.contains('\0')
    {
        return Err(invalid(
            "name",
            "The name has characters that aren't valid text.",
        ));
    }
    let password = optional_text(&input, "password")?;

    let all = changes::load(&user, &config).await?;
    let password_confirmed = changes::needs_password(&all, &factor, &config);

    if password_confirmed {
        changes::confirm_password(&user, &factor, password, &request, &config).await?;
    }

    let proved = skips::proves(
        &user,
        &session,
        &request,
        &input,
        "replace",
        factor.key(),
        None,
        &config,
    )
    .await?;

    if !proved
        && let Some(freeze) =
            changes::ensure_may_add(&Account::of(&user, &config)?, &all, &factor, &config).await?
    {
        changes::refuse_enrollment(&user, &factor, "frozen").await?;

        return refused(
            &request,
            Refused::Frozen(freeze, true),
            &user,
            &session,
            &config,
        )
        .await;
    }

    // Enrolling a code factor sends a code, wherever the user asks for it
    // to go, so it counts toward the account's codes.
    if factor.sends_codes() {
        crate::codes::sender::<P::User>(&factor, &config).await?;
        let account = Account::of(&user, &config)?;
        let bucket = crate::codes::send_bucket(&request, &config, &account, true).await?;
        crate::codes::sending(&factor, &account, bucket, &config).await?;
    }

    let id = laravel::str::random(40);

    // A link to an identity provider sends the user there, and its
    // callback, which the enrollment's ID ties it to, finishes it.
    let begun = if factor == Factor::Sso {
        super::sso::begin_link(&user, &id, &input, &session, &request, &config).await?
    } else {
        enrollment::begin(
            &factor,
            &user,
            &request,
            &input,
            &config,
            request.encrypter()?,
        )
        .await?
    };

    let mut state = begun.state;
    state.insert(PROVED.to_owned(), Value::Bool(proved));
    state.insert(
        PASSWORD_CONFIRMED.to_owned(),
        Value::Bool(password_confirmed),
    );

    let keep_for = i64::try_from(config.enrollments.as_secs()).unwrap_or(i64::MAX);

    enrollment::put(
        &session,
        &Enrollment {
            id,
            factor: factor.key().to_owned(),
            state,
            expires_at: unix_now().saturating_add(keep_for),
            user: enrollment::owner(&user, &config)?,
        },
    )
    .await?;

    status(
        &request,
        "enrollment-started",
        json!({ "factor": factor.key(), "enrollment": begun.props }),
    )
}

/// `POST /user/authenticators/{factor}/confirm`: finish enrolling once the
/// user proves it works. What let it past the freeze, or took the password,
/// was given when it began. When it's refused anyway, because the account
/// changed since, the enrollment is spent, and the client begins again.
pub(super) async fn confirm<P>(
    user: Authenticated<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let user = user.0;

    limit_forms(&user, "keyring.authenticators.confirm", &config).await?;

    let factor = enrollable(&user, &request, &config).await?;

    // Only one this user began: what it remembers was given by them.
    let Some(enrollment) =
        enrollment::get(&session, &factor, &enrollment::owner(&user, &config)?).await?
    else {
        return Err(changes::invalid_because(
            crate::http::RefusalReason::Expired,
            factor.field(&config.username),
            enrollment::EXPIRED,
        ));
    };

    let input = input(&request);
    enrollment::validate(&factor, &input)?;

    let all = changes::load(&user, &config).await?;
    let confirmed = enrollment::confirm(
        &factor,
        &user,
        &request,
        &enrollment,
        &input,
        &all,
        &session,
        &config,
        request.encrypter()?,
    )
    .await;

    // A proof the factor turns down goes on record, whether the factor says
    // no or refuses it with a message of its own.
    let adding = match confirmed {
        Ok(Some(adding)) => adding,
        Ok(None) => {
            changes::refuse_enrollment(&user, &factor, "invalid").await?;

            return Err(changes::invalid_because(
                crate::http::RefusalReason::InvalidProof,
                factor.field(&config.username),
                enrollment::INVALID,
            ));
        }
        Err(error) => {
            if error.is::<InvalidInput>() {
                changes::refuse_enrollment(&user, &factor, "invalid").await?;
            }

            return Err(error);
        }
    };

    // Each enrollment adds its authenticator once, whichever copy of the
    // session it comes back in.
    if !enrollment::claim(&enrollment).await? {
        return Err(changes::invalid_because(
            crate::http::RefusalReason::Expired,
            factor.field(&config.username),
            enrollment::EXPIRED,
        ));
    }

    let account = Account::of(&user, &config)?;
    let used_codes =
        crate::assurance::recovery_codes_used(&session, &account, &all, &config).await?;

    let added = changes::add(
        &user,
        adding,
        Some(&session),
        false,
        enrollment.state_bool(PROVED),
        enrollment.state_bool(PASSWORD_CONFIRMED),
        &config,
        request.encrypter()?,
    )
    .await;

    enrollment::forget(&session, &factor).await;

    let added = match added {
        Ok(added) => added,
        // Saved, and then something failed, an `AuthenticatorAdded`
        // listener say: the other sessions still go, if asked, and the
        // session still gets its new ID, as the PHP package's `confirm()`
        // has it. The failure is the one returned.
        Err(Refused::AfterSaved(saved, error)) => {
            if !used_codes.is_empty() {
                let now_id = changes::load(&user, &config).await.ok().and_then(|now| {
                    now.into_iter()
                        .find(|a| a.factor == Factor::Recovery)
                        .map(|a| a.id)
                });
                crate::assurance::recovery_codes_replaced(&session, &used_codes, now_id.as_deref());
            }

            let _ = after_change(
                &*users,
                &user,
                &session,
                &request,
                &config,
                (factor != Factor::Recovery).then_some((&*saved, None)),
                sign_out_others(&input),
            )
            .await;

            // The session is saved with the error's answer and keeps its new
            // record, as the PHP package's does: it isn't a sign in whose
            // session failed to save, for `EndUnsavedSignIns` to end.
            if let Some(record) = request.extension::<SignInRecord>() {
                record.take();
            }

            return Err(error);
        }
        Err(Refused::Error(error)) if laravel::db::is_unique_violation(&error) => {
            changes::refuse_enrollment(&user, &factor, "invalid").await?;

            return Err(changes::invalid_because(
                crate::http::RefusalReason::InvalidProof,
                factor.field(&config.username),
                enrollment::INVALID,
            ));
        }
        Err(refusal) => return refused(&request, refusal, &user, &session, &config).await,
    };

    if !used_codes.is_empty() {
        let now_id = if factor == Factor::Recovery {
            Some(added.authenticator.id.clone())
        } else {
            changes::load(&user, &config)
                .await?
                .into_iter()
                .find_map(|a| (a.factor == Factor::Recovery).then_some(a.id))
        };
        crate::assurance::recovery_codes_replaced(&session, &used_codes, now_id.as_deref());
    }

    after_change(
        &*users,
        &user,
        &session,
        &request,
        &config,
        (factor != Factor::Recovery).then_some((&added.authenticator, None)),
        sign_out_others(&input),
    )
    .await?;

    let address = user.mail_address();
    let email = address.as_ref().map(laravel::mail::Address::email);
    let mut data = json!({ "authenticator": added.authenticator.present_managed(email, &config) });
    if let Some(codes) = added.recovery_codes {
        data["recoveryCodes"] = json!(codes);
    }

    // Where they were going when sent here, as data rather than a redirect:
    // a page with new recovery codes on it has to stay up until they're
    // saved. It only comes back once the account can meet what sent them
    // here, so an emailed code, which isn't a second factor, leaves it saved
    // for one that is. New recovery codes meet no requirement, so they'd
    // only be sent back here.
    if factor != Factor::Recovery
        && let Some(url) = super::detours::pull(
            &session,
            &request,
            &user,
            &config,
            super::detours::ENROLLMENT,
        )
        .await?
    {
        data["continue"] = json!(url);
    }

    status(&request, "authenticator-added", data)
}

/// What follows a sign-in method being saved or removed, as the PHP
/// package's `added()` and `signOutOthers()` have it: the other sessions
/// signed out, if asked, and a new sign-in method counted as verified in
/// this session, which gets one new ID either way. New recovery codes prove
/// nothing, and a removal adds nothing (`enrolled` is `None`). With the new
/// method comes what it proved, where its factor says more than its kind,
/// as a link's identity provider does.
pub(super) async fn after_change<P>(
    users: &P,
    user: &P::User,
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
    enrolled: Option<(&Authenticator, Option<crate::login::Proof>)>,
    sign_out_others: bool,
) -> laravel::Result<()>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    if enrolled.is_none() && !sign_out_others {
        return Ok(());
    }

    let account = Account::of(user, config)?;
    let now = unix_now();

    let signed_out = if sign_out_others {
        let current = session.get::<String>(sessions::KEY);

        Some(
            super::sessions::sign_out_everywhere(
                users,
                user,
                &account,
                current.as_deref(),
                crate::sessions::EndReason::SignedOutEverywhere,
                now,
            )
            .await,
        )
    } else {
        None
    };

    // The session moves to a new ID and record whatever became of the
    // sign-out, and counts the new method as proved.
    let rotated = rotate(user, &account, session, request, config, enrolled, now).await;
    if signed_out.is_some() && rotated.is_ok() {
        crate::auth_events::renew_recaller(users, user, &account).await;
    }

    let count = signed_out.transpose()?;
    rotated?;

    if let Some(count) = count {
        events::dispatch(events::SessionsRevoked {
            user: user.clone(),
            count,
        })
        .await?;
    }

    Ok(())
}

/// Move the session to a new ID and record, as the PHP package's
/// `SignIn::enrolled()`, with the new method counted as verified and the
/// record's level raised to what the session has now proved.
async fn rotate<U>(
    user: &U,
    account: &Account,
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
    enrolled: Option<(&Authenticator, Option<crate::login::Proof>)>,
    now: i64,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let contested = sessions::rotate(account, session, now).await?;
    super::contested(user, contested, request.encrypter()?).await?;

    if let Some((authenticator, proved)) = enrolled {
        let proof = proved
            .unwrap_or_else(|| keyring::verified(authenticator, None, config))
            .proved_now();
        crate::assurance::record(session, &[proof]);
    }

    if let Some(id) = session.get::<String>(sessions::KEY) {
        sessions::elevate(&id, crate::assurance::level(session, config).await?).await?;

        // The session's new record, for `EndUnsavedSignIns` to end if the
        // session it's in can't be saved.
        if let Some(record) = request.extension::<SignInRecord>() {
            record.note(&id);
        }
    }

    Ok(())
}

/// `PATCH /user/authenticators/{authenticator}`: rename an authenticator,
/// or choose the default. While the account is frozen, renaming an
/// established one takes a proof of an established method, for giving this
/// one this name.
pub(super) async fn update<P>(
    user: Authenticated<P::User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    P::User: ReceivesMail,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let user = user.0;
    let id = request.route(AUTHENTICATOR).unwrap_or_default().to_owned();
    let authenticator = changes::find(&user, &id, &config).await?;
    let input = input(&request);

    let mut errors = InvalidInput::new();
    let given = enrollment::as_laravel_reads(input.get("name"));
    let name = match given.as_ref() {
        None => None,
        value => match enrollment::name_error(value, false) {
            Some(message) => {
                errors.add("name", message);
                None
            }
            None => value.and_then(Value::as_str).map(str::to_owned),
        },
    };
    let default = match input.get("default") {
        None => None,
        Some(Value::Null) => {
            errors.add("default", "The default field must be true or false.");
            None
        }
        // The default is what the challenge page asks for first. Recovery
        // codes are a fallback, never that, and a factor that never answers
        // a challenge, like an identity provider's link or a non-challengeable
        // primary factor, can't be, as the PHP package's
        // `AuthenticatorController::update()` prohibits.
        Some(_)
            if authenticator.factor == Factor::Recovery
                || !authenticator.factor.answers_challenges() =>
        {
            errors.add("default", "The default field is prohibited.");
            None
        }
        Some(value) => match enrollment::boolean(value) {
            Some(default) => Some(default),
            None => {
                errors.add("default", "The default field must be true or false.");
                None
            }
        },
    };

    if !errors.is_empty() {
        return Err(errors.into());
    }

    let proved = match &name {
        Some(name) => {
            skips::proves(
                &user,
                &session,
                &request,
                &input,
                "rename",
                &authenticator.id,
                Some(name),
                &config,
            )
            .await?
        }
        None => false,
    };

    match changes::update(&user, &authenticator, name, default, proved, &config).await {
        Ok(updated) => status(
            &request,
            "authenticator-updated",
            json!({ "authenticator": updated.present_managed(
                user.mail_address().as_ref().map(laravel::mail::Address::email),
                &config,
            ) }),
        ),
        Err(refusal) => refused(&request, refusal, &user, &session, &config).await,
    }
}

/// `DELETE /user/authenticators/{authenticator}`: remove an authenticator,
/// with the password when it's the last second factor, and the other
/// sessions with it when asked.
pub(super) async fn destroy<P>(
    user: Authenticated<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let user = user.0;

    limit_forms(&user, "keyring.authenticators.destroy", &config).await?;

    let id = request.route(AUTHENTICATOR).unwrap_or_default().to_owned();
    let input = input(&request);
    let password = optional_text(&input, "password")?;

    if let Some(value) = input.get("sign_out_others")
        && enrollment::boolean(value).is_none()
    {
        return Err(invalid(
            "sign_out_others",
            "The sign out others field must be true or false.",
        ));
    }

    // A proof of an established method, for removing this one, lets it
    // past the freeze.
    let proved = skips::proves(
        &user, &session, &request, &input, "remove", &id, None, &config,
    )
    .await?;

    let others = sign_out_others(&input);
    let owned_before = others && changes::owned(&user, &id, &config).await?.is_some();

    match changes::remove(
        &*users, &user, &id, password, false, proved, &request, &config,
    )
    .await
    {
        Ok(_) => {
            after_change(&*users, &user, &session, &request, &config, None, others).await?;

            status(&request, "authenticator-removed", json!({}))
        }
        Err(refusal) => {
            // Removed, and then something failed: the other sessions still
            // go, if asked. The failure is the one returned.
            if owned_before
                && matches!(refusal, Refused::Error(_))
                && changes::owned(&user, &id, &config).await?.is_none()
            {
                let _ = after_change(&*users, &user, &session, &request, &config, None, true).await;
            }

            refused(&request, refusal, &user, &session, &config).await
        }
    }
}

/// `POST /user/authenticators/{factor}/proof-options`: a challenge for one
/// of the user's established authenticators of this factor to answer, to
/// make one change while the account is frozen: `remove` an authenticator
/// (its ID as `target`), `rename` one to `name`, or `replace` a factor's
/// (its key). For a key, it's the options its browser signs.
pub(super) async fn proof_options<P>(
    user: Authenticated<P::User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let user = user.0;

    limit_forms(&user, "keyring.authenticators.proof-options", &config).await?;

    let input = input(&request);
    let mut errors = InvalidInput::new();

    let action = match input.get("action") {
        None | Some(Value::Null) => {
            errors.add("action", "The action field is required.");
            None
        }
        Some(Value::String(action)) if skips::ACTIONS.contains(&action.as_str()) => {
            Some(action.clone())
        }
        Some(Value::String(_)) => {
            errors.add("action", "The selected action is invalid.");
            None
        }
        Some(_) => {
            errors.add("action", "The action field must be a string.");
            None
        }
    };
    let target = match input.get("target") {
        None | Some(Value::Null) => {
            errors.add("target", "The target field is required.");
            None
        }
        Some(Value::String(target)) if target.is_empty() => {
            errors.add("target", "The target field is required.");
            None
        }
        Some(Value::String(target)) if target.chars().count() > 255 => {
            errors.add(
                "target",
                "The target field must not be greater than 255 characters.",
            );
            None
        }
        Some(Value::String(target)) => Some(target.clone()),
        Some(_) => {
            errors.add("target", "The target field must be a string.");
            None
        }
    };
    let renaming = action.as_deref() == Some("rename");
    let given = enrollment::as_laravel_reads(input.get("name"));
    let name = match given.as_ref() {
        None | Some(Value::Null) if renaming => {
            errors.add("name", "The name field is required when action is rename.");
            None
        }
        None | Some(Value::Null) => None,
        Some(_) if !renaming => {
            errors.add(
                "name",
                "The name field is prohibited unless action is in rename.",
            );
            None
        }
        value => match enrollment::name_error(value, false) {
            Some(message) => {
                errors.add("name", message);
                None
            }
            None => value.and_then(Value::as_str).map(str::to_owned),
        },
    };

    if !errors.is_empty() {
        return Err(errors.into());
    }

    let factor = Factor::from_key(request.route("factor").unwrap_or_default());

    if !config.registers(&factor) {
        return Err(laravel::abort(404));
    }

    let all = changes::load(&user, &config).await?;
    let props = skips::options(
        &user,
        &session,
        &all,
        &factor,
        action.as_deref().unwrap_or_default(),
        target.as_deref().unwrap_or_default(),
        name.as_deref(),
        &config,
    )
    .await?;

    Ok(Json(props).into_response())
}
