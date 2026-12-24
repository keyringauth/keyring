//! Where the user is signed in by device, and signing devices out, as the
//! PHP package's `DeviceController`, with `features.devices`: the devices
//! list, signing one device out or every other session, and the signed
//! "this wasn't me" link a new-device email carries.
//!
//! The link's `GET` changes nothing, so a mail scanner that opens it signs
//! nobody out. Its page's button posts the link's `expires` and `signature`
//! back in the body, to the same path without them.

use laravel::auth::{Auth, Authenticatable, Authenticated, UserProvider};
use laravel::container::Inject;
use laravel::http::{Json, Request, Response};
use laravel::session::Session;
use serde_json::{Value, json};

use super::{config, page, status};
use crate::account::Account;
use crate::actions::Input;
use crate::devices;
use crate::events;
use crate::login::{self, unix_now};
use crate::sessions::{self, EndReason, Idle};
use crate::signed;
use crate::user::IntegerId;

/// `GET /user/devices`: the user's devices that haven't been signed out,
/// most recently seen first, as the PHP package's `DeviceManager::list()`.
pub(super) async fn index<U>(
    user: Authenticated<U>,
    request: Request,
) -> laravel::Result<Json<Value>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();
    let account = Account::of(&*user, &config)?;
    let sessions = sessions::active(&account, unix_now(), Idle::of(&config)).await?;
    let devices = devices::list(&request, &config, &account, &sessions).await?;

    Ok(Json(json!({ "devices": devices })))
}

/// `DELETE /user/devices/{device}`: sign one of the user's devices out. Its
/// sessions end, it stops being trusted, and the user's remember token
/// changes. Signing out this browser's device signs this session out too,
/// and the answer sends it to log in, as does signing out a device this
/// session was on before "remember me" moved it to this browser,
/// which ends it as well. Someone else's device, one already
/// signed out, and one that never existed are all the `404` a missing one
/// gets.
pub(super) async fn destroy<P>(
    user: Authenticated<P::User>,
    users: Inject<P>,
    auth: Auth<P::User>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let account = Account::of(&*user, &config)?;
    let id = request.route("device").unwrap_or_default().to_owned();

    let Some(device) = devices::owned(&account, &id).await? else {
        // The attempt goes on record, as the PHP package's `refuse()`.
        events::dispatch(events::AccessRefused {
            user: user.0,
            resource: "device".to_owned(),
            id,
        })
        .await?;

        return Err(laravel::abort(404));
    };

    let current = devices::find(devices::token(&request, &config).as_deref(), &account).await?;

    devices::revoke(&*users, Some(&*user), &account, &device, false).await?;

    // This session ended too when it was on the device before "remember me"
    // moved it to this browser. Not while impersonating, though the route
    // refuses that: signing out would empty the session holding the
    // impersonator's parked one, where the session middleware sends them
    // back instead (as `sign_out_if_ended`).
    let ended = match session.get::<String>(sessions::KEY) {
        Some(id)
            if current.as_deref() != Some(device.id.as_str())
                && !crate::impersonation::active(&session) =>
        {
            sessions::latest(&id)
                .await?
                .is_some_and(|record| record.revoked_at.is_some() && record.replaced_by.is_none())
        }
        _ => false,
    };

    if ended || current.as_deref() == Some(device.id.as_str()) {
        login::sign_out(&auth, &session, EndReason::DeviceRevoked).await?;

        return status(&request, "device-revoked", Some(crate::urls::url("/login")));
    }

    crate::auth_events::renew_recaller(&*users, &*user, &account).await;

    status(&request, "device-revoked", None)
}

/// `DELETE /user/devices`: sign out everywhere but here, as
/// `DELETE /user/sessions` does.
pub(super) async fn destroy_others<P>(
    user: Authenticated<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    super::sessions::sign_out_others(
        user,
        &*users,
        &session,
        &request,
        "keyring.devices.destroy-others",
    )
    .await
}

/// `GET /devices/{device}/report`: the page the signed "this wasn't me"
/// link opens, for whoever opens it. It changes nothing: its button posts
/// the link's `expires` and `signature` in the body, to the same path.
pub(super) async fn page_for_link<U>(auth: Auth<U>, request: Request) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = config();
    let path = request.path().to_owned();
    let user = auth.user().await?;

    // `keyring.signed:relative`, which puts a link it turns away on record.
    if let Err(refused) = signed::check(&path, request.uri().query(), unix_now()) {
        return Err(link_refused(user.as_ref(), "keyring.devices.report", refused).await?);
    }

    super::forms::limit_pages(&config, &request, user.as_ref(), "keyring.devices.report").await?;

    let id = request.route("device").unwrap_or_default();
    let Some(device) = devices::by_id(id).await? else {
        return Err(laravel::abort(404));
    };

    page(
        &request,
        "device-report",
        json!({
            "device": device.description(),
            "url": path,
            "expires": query_value(&request, "expires").unwrap_or_default(),
            "signature": query_value(&request, "signature").unwrap_or_default(),
        }),
    )
}

/// `POST /devices/{device}/report`: the page's button, with the link's
/// `expires` and `signature` in the body. It signs the device out without
/// anyone signing in: its sessions end, it stops being trusted, and its
/// owner's remember token changes. Then on to log in, with the
/// `device-reported` status. A browser on the device it signs out is
/// signed out here, as signing out this browser's device is (see
/// `sign_out_if_ended`).
pub(super) async fn report<P>(
    auth: Auth<P::User>,
    users: Inject<P>,
    session: Session,
    request: Request,
) -> laravel::Result<Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    let config = config();
    let signed_in = auth.user().await?;

    super::forms::limit(
        &config,
        &request,
        signed_in.as_ref(),
        "keyring.devices.report.store",
    )
    .await?;

    // `ValidatePostedSignature`: only the body's, so a signature left in the
    // URL is refused rather than written to access logs a second time.
    let input: Input = request.parse().unwrap_or_default();
    let text = |name: &str| {
        input
            .get(name)
            .and_then(Value::as_str)
            .unwrap_or_default()
            .to_owned()
    };

    if let Err(refused) = signed::check_posted(
        request.path(),
        &text("expires"),
        &text("signature"),
        unix_now(),
    ) {
        return Err(
            link_refused(signed_in.as_ref(), "keyring.devices.report.store", refused).await?,
        );
    }

    let id = request.route("device").unwrap_or_default();
    let Some(device) = devices::by_id(id).await? else {
        return Err(laravel::abort(404));
    };

    if device.revoked_at.is_none() {
        let owner = devices::owner(&*users, &config, &device).await?;
        let account = Account {
            id: device.authenticatable_id,
            kind: device.authenticatable_type.clone(),
            session_kind: config.session_user_type.clone(),
        };

        devices::revoke(&*users, owner.as_ref(), &account, &device, true).await?;
    }

    super::sign_out_if_ended(&auth, &session, EndReason::DeviceReported).await?;

    status(
        &request,
        "device-reported",
        Some(crate::urls::url("/login")),
    )
}

/// A link turned away: on record ([`LinkRefused`](events::LinkRefused)),
/// and Laravel's `403` "Invalid signature.".
async fn link_refused<U: Authenticatable>(
    user: Option<&U>,
    link: &str,
    refused: signed::Refused,
) -> laravel::Result<laravel::Error> {
    events::dispatch(events::LinkRefused {
        link: link.to_owned(),
        reason: refused.reason().to_owned(),
        user: user.cloned(),
    })
    .await?;

    Ok(laravel::abort_with(403, "Invalid signature."))
}

fn query_value(request: &Request, name: &str) -> Option<String> {
    request.uri().query().and_then(|query| {
        url::form_urlencoded::parse(query.as_bytes())
            .find(|(key, _)| key == name)
            .map(|(_, value)| value.into_owned())
    })
}
