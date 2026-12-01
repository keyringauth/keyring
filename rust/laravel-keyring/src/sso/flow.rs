//! The two halves of signing in with a provider, the PHP package's
//! `Sso::start()` and `Sso::complete()`, and what its `SingleSignOn` factor
//! does with the identity that comes back: find the link it's for, say
//! what it proved, and keep the link up to date.

use laravel::db;
use laravel::session::Session;
use laravel::time::Timestamp;
use serde_json::{Map, Value, json};

use super::{
    AuthorizationRequest, CONFIRM, Identity, LEEWAY, SsoFailed, SsoFailure, SsoFreshness, pending,
};
use crate::config::KeyringConfig;
use crate::login::authenticators::Authenticator;
use crate::login::{Factor, Proof, unix_now};

/// How much of a provider's `amr` and `acr` a proof keeps, as the PHP
/// package's `SingleSignOn::AMR_VALUES`, `AMR_VALUE` and `ACR_VALUE`.
const AMR_VALUES: usize = 10;

/// Start signing in with a provider: the URL to send the user to. The
/// request is kept in the session, and `redirect_uri` is where the provider
/// sends them back to. `max_age` asks for a sign in at the provider no
/// older than that many seconds, which only a provider that can reauthenticate
/// can be asked for.
///
/// A provider that isn't configured is a `404`, as the PHP package's routes
/// answer for one. A provider whose metadata can't be read fails with
/// [`SsoFailed`], and leaves nothing in the session.
#[allow(clippy::too_many_arguments)]
pub(crate) async fn start(
    session: &Session,
    config: &KeyringConfig,
    name: &str,
    purpose: &str,
    redirect_uri: &str,
    data: Map<String, Value>,
    max_age: Option<i64>,
    login_hint: Option<String>,
) -> laravel::Result<String> {
    let provider = super::provider(config, name)?.ok_or_else(|| laravel::abort(404))?;

    if max_age.is_some_and(|max_age| max_age < 0 || !provider.supports_reauthentication()) {
        return Err(laravel::Error::msg(format!(
            "Identity provider [{name}] can't be asked for a sign in no older than [{}] seconds.",
            max_age.unwrap_or_default()
        )));
    }

    let request = AuthorizationRequest::make(
        name,
        purpose,
        redirect_uri,
        data,
        max_age,
        login_hint,
        config.sso.request_for,
    )?;

    // The URL first, so a provider that can't be reached leaves nothing in
    // the session.
    let url = provider.authorization_url(config, &request).await?;

    pending::put(session, &request)?;

    Ok(url)
}

/// Who the provider sent back, from its callback's query string. The
/// request its state names is taken from the session first, so it's spent
/// whether or not the rest succeeds, and it has to have been started for
/// this provider. One started with a `max_age` has to come back with an
/// `auth_time` within it of when the user was sent there, give or take
/// [`LEEWAY`], and not in the future.
pub(crate) async fn complete(
    session: &Session,
    config: &KeyringConfig,
    query: &Map<String, Value>,
    name: &str,
) -> laravel::Result<Identity> {
    let provider = super::provider(config, name)?.ok_or_else(|| laravel::abort(404))?;

    let request = match query.get("state").and_then(Value::as_str) {
        Some(state) if !state.is_empty() => pending::pull(session, state).await?,
        _ => None,
    };

    let Some(request) = request else {
        return Err(SsoFailed::because(
            SsoFailure::InvalidState,
            "The callback's state is missing, unknown, already used or expired.",
        )
        .into());
    };

    if request.provider != name {
        return Err(SsoFailed::because(
            SsoFailure::InvalidState,
            format!(
                "The callback for [{name}] has the state of a sign in with [{}].",
                request.provider
            ),
        )
        .into());
    }

    let identity = provider.identify(config, &request, query).await?;

    if request.max_age.is_some() && !recent_enough(identity.auth_time, &request, unix_now()) {
        return Err(SsoFailed::because(
            SsoFailure::StaleAuthentication,
            if identity.auth_time.is_none() {
                format!(
                    "[{name}] didn't say when the user signed in, which a request with max_age needs. Have it send auth_time in its ID tokens, or set the provider's \"freshness\" to \"never\"."
                )
            } else {
                format!("[{name}] says the user signed in longer ago than the request's max_age.")
            },
        )
        .into());
    }

    Ok(identity)
}

/// Whether a sign in at the provider at `auth_time` is no more than the
/// request's `max_age` older than the request, and not in the future, give
/// or take the clocks' leeway. It's measured from when the user was sent
/// there, as `max_age` is.
fn recent_enough(auth_time: Option<i64>, request: &AuthorizationRequest, now: i64) -> bool {
    auth_time.is_some_and(|auth_time| {
        auth_time >= request.created_at - request.max_age.unwrap_or_default() - LEEWAY
            && auth_time <= now + LEEWAY
    })
}

/// Where a provider sends the user back to, for signing in, linking and
/// confirming alike, so each provider has the one URL to register.
pub(crate) fn redirect_uri(name: &str) -> String {
    laravel::url::to(&format!("/auth/{name}/callback"))
}

/// A link: an account at a provider, as one of a user's authenticators.
pub(crate) struct Link {
    pub authenticator: Authenticator,
    pub owner_type: String,
    pub owner_id: i64,
    pub created_at: Option<Timestamp>,
    pub last_used_at: Option<Timestamp>,
}

impl Link {
    /// As the PHP package's `SingleSignOn::present()` gives it to the page
    /// that linked it: the factor's own, with the provider and the address
    /// it had for the account last time.
    pub(crate) fn present(&self) -> Value {
        let time = |time: &Option<Timestamp>| {
            time.map(|time| time.strftime("%Y-%m-%dT%H:%M:%S+00:00").to_string())
        };

        json!({
            "factor": Factor::Sso.key(),
            "id": self.authenticator.id,
            "name": self.authenticator.name,
            "createdAt": time(&self.created_at),
            "lastUsedAt": time(&self.last_used_at),
            "provider": self.authenticator.meta.get("provider").cloned().unwrap_or(Value::Null),
            "email": self.authenticator.meta.get("email").cloned().unwrap_or(Value::Null),
        })
    }

    pub(crate) fn belongs_to(&self, config: &KeyringConfig, user: i64) -> bool {
        self.owner_type == config.authenticatable_type && self.owner_id == user
    }
}

/// The link an account at a provider is, whoever it belongs to, or `None`
/// when nobody has linked it, as the PHP package's `SingleSignOn::linked()`.
pub(crate) async fn linked(identity: &Identity) -> laravel::Result<Option<Link>> {
    let credential = super::credential_id(&identity.issuer, &identity.subject);

    find(
        db::query!(
            "SELECT id, authenticatable_type, authenticatable_id, factor, name, secret, meta, is_default,
                credential_id, transports, created_at, last_used_at
            FROM keyring_authenticators
            WHERE factor = 'sso' AND credential_id = {credential} AND confirmed_at IS NOT NULL"
        )
        .select()
        .await?,
    )
}

async fn by_id(id: &str) -> laravel::Result<Option<Link>> {
    find(
        db::query!(
            "SELECT id, authenticatable_type, authenticatable_id, factor, name, secret, meta, is_default,
                credential_id, transports, created_at, last_used_at
            FROM keyring_authenticators WHERE id = {id}"
        )
        .select()
        .await?,
    )
}

fn find(rows: Vec<db::AnyRow>) -> laravel::Result<Option<Link>> {
    Ok(find_all(rows)?.into_iter().next())
}

/// What a sign in or a confirm with the link counts for: the strictest of
/// the freshness of the provider the identity came through and of the one
/// the link was made with, as the PHP package's `SingleSignOn::freshness()`.
pub(crate) fn freshness(
    config: &KeyringConfig,
    link: &Authenticator,
    identity: &Identity,
) -> SsoFreshness {
    SsoFreshness::strictest(&[
        super::freshness_of(config, Some(&identity.provider)),
        super::freshness_of(config, link.link_provider()),
    ])
}

/// What a sign in or a new link proves, as its freshness says: with
/// reauthenticate, proved when the provider says the user signed in, or
/// [`Proof::UNKNOWN`] without an `auth_time`; with never, unknown whatever
/// it says; with a round trip, now. As the PHP package's `provedBy()`.
pub(crate) fn proved_by(
    config: &KeyringConfig,
    link: &Authenticator,
    identity: &Identity,
) -> Proof {
    match freshness(config, link, identity) {
        SsoFreshness::Reauthenticate => proved(
            link,
            identity,
            Some(identity.auth_time.unwrap_or(Proof::UNKNOWN)),
        ),
        SsoFreshness::Never => proved(link, identity, Some(Proof::UNKNOWN)),
        SsoFreshness::RoundTrip => proved(link, identity, None),
    }
}

/// What a confirm with the link proves: now, as one that reauthenticates
/// came back with a new sign in, except where the link's sign ins are never
/// fresh, which counts toward the level alone.
pub(crate) fn proved_by_confirm(
    config: &KeyringConfig,
    link: &Authenticator,
    identity: &Identity,
) -> Proof {
    match freshness(config, link, identity) {
        SsoFreshness::Never => proved(link, identity, Some(Proof::UNKNOWN)),
        _ => proved(link, identity, None),
    }
}

/// A proof of the link now, proved at `authenticated_at` if that's
/// earlier, with what the provider said of how the user signed in there,
/// as far as it's kept.
fn proved(link: &Authenticator, identity: &Identity, authenticated_at: Option<i64>) -> Proof {
    let mut amr: Vec<String> = Vec::new();

    for value in &identity.amr {
        if amr_value(value) && !amr.contains(value) {
            amr.push(value.clone());
        }
    }

    amr.truncate(AMR_VALUES);

    Proof {
        authenticated_at,
        provider_amr: amr,
        provider_acr: identity.acr.clone().filter(|acr| acr_value(acr)),
        ..Proof::by(Factor::Sso, link.id.clone())
    }
    .proved_now()
}

/// `^[A-Za-z0-9._:/-]{1,64}$`
fn amr_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b':' | b'/' | b'-')
        })
}

/// Printable ASCII up to 255 characters.
fn acr_value(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 255
        && value.bytes().all(|byte| (0x21..=0x7e).contains(&byte))
}

/// Whether the identity confirms a step-up with the link, as the PHP
/// package's `confirmedBy()`: it came back from a confirm started for this
/// user, with this link, and when its sign ins reauthenticate, from a
/// request for a new sign in (`max_age=0`), which [`complete`] already held
/// to its `auth_time`.
pub(crate) fn confirmed_by(
    config: &KeyringConfig,
    identity: &Identity,
    user: i64,
    link: &Authenticator,
) -> bool {
    let request = &identity.request;

    request.purpose == CONFIRM
        && request.data_str("user") == Some(user.to_string().as_str())
        && request.data_str("authenticator") == Some(link.id.as_str())
        && (freshness(config, link, identity) != SsoFreshness::Reauthenticate
            || request.max_age == Some(0))
}

/// Keep what the provider just said about the link, as the PHP package's
/// `bringUpToDate()`: the address it has now, and the provider the identity
/// came through when the one the link was made with is no longer
/// configured. A sign in or confirm (`used`) also marks it used.
pub(crate) async fn bring_up_to_date(
    config: &KeyringConfig,
    link: &Authenticator,
    identity: &Identity,
    used: bool,
) -> laravel::Result<()> {
    let mut meta = link.meta.clone();
    meta.insert(
        "email".to_owned(),
        identity.email.clone().map_or(Value::Null, Value::String),
    );

    let configured = link.link_provider().is_some_and(|name| {
        config
            .sso
            .providers
            .iter()
            .any(|provider| provider.name == name)
    });

    if !configured {
        meta.insert(
            "provider".to_owned(),
            Value::String(identity.provider.clone()),
        );
    }

    let (meta, id, now) = (Value::Object(meta), &link.id, crate::time::now());

    if used {
        db::query!(
            "UPDATE keyring_authenticators SET meta = {meta}, last_used_at = {now}, updated_at = {now}
            WHERE id = {id}"
        )
        .update()
        .await?;
    } else {
        db::query!(
            "UPDATE keyring_authenticators SET meta = {meta}, updated_at = {now} WHERE id = {id}"
        )
        .update()
        .await?;
    }

    Ok(())
}

/// Unlink every account at a provider linked to the user, one by one, so
/// each is logged and announced as a removal, as the PHP package's
/// `PasswordChanges::unlinkIdentityProviders()` does on a password reset:
/// each stands in for the password, so one an intruder linked would still
/// let them in after it. Even while single sign-on is off: a link left
/// behind would come back with it. Their failures in a row go with them.
pub(crate) async fn unlink_all<U>(config: &KeyringConfig, user: &U) -> laravel::Result<()>
where
    U: laravel::auth::Authenticatable,
    U::Id: crate::user::IntegerId,
{
    use crate::user::IntegerId as _;

    let (kind, id) = (&config.authenticatable_type, user.auth_id().to_i64()?);
    let links = find_all(
        db::query!(
            "SELECT id, authenticatable_type, authenticatable_id, factor, name, secret, meta, is_default,
                credential_id, transports, created_at, last_used_at
            FROM keyring_authenticators
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND factor = 'sso'"
        )
        .select()
        .await?,
    )?;

    for link in links {
        let link_id = &link.authenticator.id;

        db::query!("DELETE FROM keyring_authenticators WHERE id = {link_id}")
            .delete()
            .await?;
        db::query!(
            "DELETE FROM keyring_failure_counts
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id} AND authenticator = {link_id}"
        )
        .delete()
        .await?;

        crate::events::dispatch(crate::events::AuthenticatorRemoved {
            user: user.clone(),
            authenticator: crate::events::Authenticator::from(&link.authenticator),
        })
        .await?;
    }

    Ok(())
}

fn find_all(rows: Vec<db::AnyRow>) -> laravel::Result<Vec<Link>> {
    rows.iter()
        .map(|row| {
            Ok(Link {
                authenticator: Authenticator::from_row(row)?,
                owner_type: row.try_get("authenticatable_type")?,
                owner_id: row.try_get("authenticatable_id")?,
                created_at: row.try_get("created_at")?,
                last_used_at: row.try_get("last_used_at")?,
            })
        })
        .collect()
}

/// The link as it is now, after [`bring_up_to_date`].
pub(crate) async fn reload(id: &str) -> laravel::Result<Option<Link>> {
    by_id(id).await
}

/// Save the account the provider vouched for as a new link of the user's,
/// confirmed, as the PHP package's `confirmEnrollment()` makes it and
/// `AuthenticatorChanges::add()` saves it: named after the provider and the
/// address, never the default, and marked as added without the password
/// where adding it didn't take one.
pub(crate) async fn create(
    config: &KeyringConfig,
    user: i64,
    identity: &Identity,
    label: &str,
    password_confirmed: bool,
) -> laravel::Result<Link> {
    let name: String = match &identity.email {
        Some(email) => format!("{label} ({email})"),
        None => label.to_owned(),
    }
    .chars()
    .take(64)
    .collect::<String>()
    .trim_end()
    .to_owned();

    let mut meta = Map::new();
    meta.insert("provider".to_owned(), json!(identity.provider));
    meta.insert("issuer".to_owned(), json!(identity.issuer));
    meta.insert("subject".to_owned(), json!(identity.subject));
    meta.insert("email".to_owned(), json!(identity.email));

    if !password_confirmed {
        meta.insert("added_without_password".to_owned(), Value::Bool(true));
    }

    let id = laravel::str::ulid().to_string().to_lowercase();
    let credential = super::credential_id(&identity.issuer, &identity.subject);
    let (kind, meta, now) = (
        &config.authenticatable_type,
        Value::Object(meta),
        crate::time::now(),
    );

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, credential_id, meta,
                confirmed_at, created_at, updated_at)
        VALUES ({id}, {kind}, {user}, 'sso', {name}, {credential}, {meta}, {now}, {now}, {now})"
    )
    .insert()
    .await?;

    by_id(&id)
        .await?
        .ok_or_else(|| laravel::Error::msg("the link that was just saved can't be found"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn request(max_age: Option<i64>, created_at: i64) -> AuthorizationRequest {
        AuthorizationRequest {
            provider: "p".into(),
            purpose: "confirm".into(),
            redirect_uri: String::new(),
            state: String::new(),
            nonce: String::new(),
            code_verifier: String::new(),
            expires_at: 0,
            data: Map::new(),
            max_age,
            created_at,
            login_hint: None,
        }
    }

    #[test]
    fn amr_and_acr_are_kept_as_far_as_theyre_safe() {
        assert!(amr_value("pwd"));
        assert!(amr_value("urn:mace:incommon:iap:silver"));
        assert!(!amr_value(""));
        assert!(!amr_value("with space"));
        assert!(!amr_value(&"a".repeat(65)));
        assert!(acr_value("urn:acr:2"));
        assert!(!acr_value("a b"));
        assert!(!acr_value(&"a".repeat(256)));
    }

    #[test]
    fn a_sign_in_has_to_be_no_older_than_max_age_from_when_the_user_was_sent() {
        let now = 1_700_000_000;
        let sent = request(Some(0), now - 30);

        assert!(recent_enough(Some(now - 20), &sent, now));
        // Within the clocks' leeway before the request.
        assert!(recent_enough(Some(now - 30 - LEEWAY), &sent, now));
        assert!(!recent_enough(Some(now - 31 - LEEWAY), &sent, now));
        // Never from the future.
        assert!(!recent_enough(Some(now + LEEWAY + 5), &sent, now));
        assert!(!recent_enough(None, &sent, now));
    }
}
