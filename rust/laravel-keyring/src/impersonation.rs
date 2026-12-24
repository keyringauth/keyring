//! Signing in as another user, and coming back, as the PHP package's
//! `Impersonation` does it. Everything goes through Keyring's own sessions
//! rather than around them:
//!
//! - The impersonated session is a record of its own in the registry, on a
//!   new session ID, that proved nothing, is never remembered and is on no
//!   device. It names the impersonator and the record of their own session.
//! - The impersonator's session is parked, not ended: its record stays good
//!   (kept from idling out while they're active), and their "remember me"
//!   cookies are left as they are. What it proved is kept aside in the
//!   session, where nothing reads it until they come back, and its levels
//!   lapse on their own clocks as they would in that session.
//! - Coming back takes that record still being good, the impersonator still
//!   being someone who may sign in, on the password they had when it
//!   started, and the browser's session still being the impersonation it
//!   started. Otherwise the browser is signed out, and the parked record
//!   ends with it. They come back at AAL1 at most, with nothing counting as
//!   fresh: a page of the user's could have sent them back.
//!
//! The user's own sign-in events don't fire, so nothing that listens for a
//! sign in (new device emails, "was this you?") takes it for one.

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::http::Request;
use laravel::notification::ReceivesMail;
use laravel::session::Session;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::account::Account;
use crate::actions;
use crate::assurance::{self, Scratch};
use crate::config::KeyringConfig;
use crate::events::{self, ImpersonationEndReason};
use crate::login::unix_now;
use crate::security_log::{self, Entry};
use crate::sessions::{self, EndReason, Idle, Record};
use crate::user::IntegerId;

/// Where the browser's session keeps what it needs to go back: the PHP
/// package's `Impersonation::KEY`.
pub(crate) const KEY: &str = "keyring.impersonation";

/// How many seconds after another request claimed an impersonation's end
/// its answer may still be on its way to the browser, as the PHP package's
/// `ReplacedSessions::SENT_WITHIN`.
const CLAIMED_WITHIN: i64 = 10;

/// Marks a request that left the browser's session to another of its
/// requests, which ended the impersonation just before and hands the
/// browser the session it goes on with, as the PHP package's
/// `ReplacedSessions::LEFT`: its answer may reach the browser after that
/// one's, so [`EndUnsavedSignIns`](crate::http::EndUnsavedSignIns) takes
/// its session and XSRF cookies off, and its signed-out answer clears what
/// the browser stored but not its cache, which Chromium would wait on.
///
/// It notes when the request arrived, before the session lock, as the PHP
/// package's `ReplacedSessions::STARTED`.
#[derive(Debug, Clone)]
pub(crate) struct LeftToAnother {
    left: Arc<std::sync::atomic::AtomicBool>,
    started: i64,
}

impl LeftToAnother {
    pub(crate) fn arrived() -> Self {
        Self {
            left: Arc::default(),
            started: unix_now(),
        }
    }

    fn leave(&self) {
        self.left.store(true, std::sync::atomic::Ordering::SeqCst);
    }

    pub(crate) fn left(&self) -> bool {
        self.left.load(std::sync::atomic::Ordering::SeqCst)
    }
}

/// Whether the request left the browser's session to another
/// ([`LeftToAnother`]).
pub(crate) fn left_to_another(request: &Request) -> bool {
    request
        .extension::<LeftToAnother>()
        .is_some_and(LeftToAnother::left)
}

/// Why Keyring wouldn't start an impersonation, as the PHP package's
/// `ImpersonationRefusal`. `Disabled` and `NoCallback` mean the application
/// hasn't set it up yet, rather than that this impersonator was turned
/// down. Keyring's routes answer every refusal the same, so the answer
/// never says why; the security log does, and [`refusal()`] and
/// [`ImpersonationRefused::reason()`] tell the application's own code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub enum ImpersonationRefusal {
    /// `features.impersonation` is off.
    Disabled,
    /// The feature is on, but nobody was given a say in who may
    /// ([`allow_impersonation_when`](crate::KeyringServiceProvider::allow_impersonation_when)).
    NoCallback,
    /// The impersonator asked to sign in as themselves: the PHP package's
    /// `Self`, which Rust keeps for itself. Its value is `self`.
    Myself,
    /// The application's answer wasn't yes, or the user may not sign in.
    NotAllowed,
    /// Nobody has the ID asked for. It's only logged: the answer is
    /// `NotAllowed`'s, so it doesn't say which IDs have an account.
    NotFound,
    /// The session is impersonating someone already. It's one at a time.
    Impersonating,
    /// The impersonator's session has no record in the registry, so there
    /// would be nothing to come back to.
    Unregistered,
    /// The impersonator is signed in with a bearer token. Impersonation
    /// parks their session and counts on the browser's cookies to come
    /// back, so it's kept to cookie sessions.
    Bearer,
}

impl ImpersonationRefusal {
    /// Its value, as the PHP package's enum has it and the security log
    /// writes it: `disabled`, `no_callback`, `self`, `not_allowed`,
    /// `not_found`, `impersonating`, `unregistered` or `bearer`.
    pub fn key(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::NoCallback => "no_callback",
            Self::Myself => "self",
            Self::NotAllowed => "not_allowed",
            Self::NotFound => "not_found",
            Self::Impersonating => "impersonating",
            Self::Unregistered => "unregistered",
            Self::Bearer => "bearer",
        }
    }
}

/// A start Keyring refused, as the PHP package's `ImpersonationRefused`:
/// the error [`impersonate()`] fails with, a `403`, with the message
/// every refusal answers with. Find it with
/// `error.downcast_ref::<ImpersonationRefused>()`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ImpersonationRefused(pub(crate) ImpersonationRefusal);

impl ImpersonationRefused {
    /// Why it was refused. An ID nobody has is only logged as `NotFound`:
    /// it's refused as `NotAllowed`.
    pub fn reason(&self) -> ImpersonationRefusal {
        self.0
    }
}

impl std::fmt::Display for ImpersonationRefused {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(REFUSED)
    }
}

impl std::error::Error for ImpersonationRefused {}

/// The message every refusal answers with.
pub(crate) const REFUSED: &str = "You can't sign in as that user.";

/// What going back takes, kept in the browser's session while it
/// impersonates someone, as the PHP package's parked state.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Parked {
    /// The impersonator's ID, and their `connection:table`.
    pub impersonator: String,
    #[serde(rename = "type")]
    pub kind: String,
    /// Their name for people to read, for a banner.
    pub name: Option<String>,
    /// The record of their own session.
    pub session: String,
    /// The impersonated session's handle.
    #[serde(default)]
    pub handle: Option<String>,
    /// The user being impersonated, and their `connection:table`.
    pub user: String,
    pub user_type: String,
    /// Whether "remember me" may bring the impersonator's session back.
    pub remembered: bool,
    pub started_at: i64,
    pub expires_at: i64,
    /// A keyed hash of the impersonator's password hash when it started, so
    /// a change since, made anywhere, keeps them from coming back.
    pub password: Option<String>,
    /// What their session proved, by key, kept aside until they come back.
    pub parked: Map<String, Value>,
    /// Its end was announced already, by a sign-out the registry failed.
    #[serde(default)]
    pub announced: bool,
}

type Boxed<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// What Keyring needs to know of the users `U` to impersonate one: finding
/// one by ID, a name to show, and changing their remember token, through
/// the user provider. The provider registers it for its user type.
pub(crate) struct Accounts<U> {
    find: Arc<dyn Fn(i64) -> Boxed<'static, Option<U>> + Send + Sync>,
    name: fn(&U) -> Option<String>,
    cycle: Arc<dyn Fn(U) -> Boxed<'static, ()> + Send + Sync>,
    step_up: StepUp<U>,
}

/// What starting asks of the impersonator's session, through the user
/// provider that confirms them: [`crate::http::step_up_to_start`].
type StepUp<U> =
    for<'a> fn(&'a Request, &'a Session, &'a U) -> Boxed<'a, Option<laravel::http::Response>>;

fn step_up_of<'a, P>(
    request: &'a Request,
    session: &'a Session,
    user: &'a P::User,
) -> Boxed<'a, Option<laravel::http::Response>>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    Box::pin(async move {
        let config = crate::http::config();

        crate::http::step_up_to_start::<P>(request, session, &config, user).await
    })
}

impl<U> Clone for Accounts<U> {
    fn clone(&self) -> Self {
        Self {
            find: Arc::clone(&self.find),
            name: self.name,
            cycle: Arc::clone(&self.cycle),
            step_up: self.step_up,
        }
    }
}

impl<U> Accounts<U>
where
    U: Authenticatable + ReceivesMail,
    U::Id: IntegerId,
{
    pub(crate) fn of<P: UserProvider<User = U>>() -> Self {
        Self {
            find: Arc::new(|id| {
                Box::pin(async move {
                    let users = laravel::container::resolve::<P>().await?;

                    users.find(&U::Id::from_i64(id)?).await
                })
            }),
            // As the PHP package names one: their name, else their
            // username. Here, the name their address has, else the address.
            name: |user| {
                let address = user.mail_address()?;

                Some(address.name().unwrap_or(address.email()).to_owned())
            },
            cycle: Arc::new(|user: U| {
                Box::pin(async move {
                    if user.remember_token().is_none() {
                        return Ok(());
                    }

                    let users = laravel::container::resolve::<P>().await?;

                    users
                        .update_remember_token(&user, &laravel::str::random(60))
                        .await
                })
            }),
            step_up: step_up_of::<P>,
        }
    }
}

impl<U: Authenticatable> Accounts<U> {
    /// The account with this ID, as long as it's the type named: another
    /// application's users can have the same IDs.
    pub(crate) async fn load(&self, id: &str, kind: Option<&str>) -> laravel::Result<Option<U>> {
        let config = crate::http::config();

        if kind != Some(config.session_user_type.as_str()) {
            return Ok(None);
        }

        match id.parse::<i64>() {
            Ok(id) => (self.find)(id).await,
            Err(_) => Ok(None),
        }
    }

    pub(crate) async fn find(&self, id: &str) -> laravel::Result<Option<U>> {
        match id.parse::<i64>() {
            Ok(id) => (self.find)(id).await,
            Err(_) => Ok(None),
        }
    }

    pub(crate) fn name(&self, user: &U) -> Option<String> {
        (self.name)(user)
    }

    /// Give the user a new remember token, if they have one, so no
    /// "remember me" cookie of theirs signs anyone in again.
    pub(crate) async fn cycle_remember_token(&self, user: U) -> laravel::Result<()> {
        (self.cycle)(user).await
    }
}

pub(crate) async fn accounts<U: Authenticatable>() -> laravel::Result<Accounts<U>> {
    Ok((*laravel::container::resolve::<Accounts<U>>().await?).clone())
}

/// What the session parked, if it's impersonating someone.
pub(crate) fn parked(session: &Session) -> Option<Parked> {
    session
        .get::<Value>(KEY)
        .and_then(|parked| serde_json::from_value(parked).ok())
}

/// Whether the request's session is impersonating someone, as the PHP
/// package's `Keyring::impersonating()`.
pub fn active(session: &Session) -> bool {
    parked(session).is_some()
}

/// The impersonation for a page to show, as in a banner with a way to stop,
/// as the PHP package's `Keyring::impersonation()`. `None` when nobody is
/// being impersonated. It's read from the session, so asking costs no query.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Banner {
    pub impersonator: Impersonator,
    #[serde(rename = "startedAt")]
    pub started_at: String,
    #[serde(rename = "expiresAt")]
    pub expires_at: String,
    /// Where to stop: `POST` or `DELETE` here. `None` with the feature off.
    #[serde(rename = "stopUrl")]
    pub stop_url: Option<String>,
}

/// Who is impersonating, as a [`Banner`] names them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[non_exhaustive]
pub struct Impersonator {
    pub id: String,
    pub name: Option<String>,
}

/// Who is impersonating the signed-in user, as the PHP package's
/// `Keyring::impersonator()`: the impersonator the session parked, loaded
/// through the user provider, or `None` when nobody is impersonating
/// anyone (or the impersonator's account can't be loaded). [`banner()`]
/// names them without a query.
///
/// # Errors
///
/// When the user provider fails, or Keyring's service provider wasn't
/// added for the user type.
pub async fn impersonator<U: Authenticatable>(session: &Session) -> laravel::Result<Option<U>> {
    let Some(parked) = parked(session) else {
        return Ok(None);
    };

    accounts::<U>()
        .await?
        .load(&parked.impersonator, Some(&parked.kind))
        .await
}

/// What a banner needs, or `None` when nobody is being impersonated.
pub fn banner(session: &Session) -> Option<Banner> {
    let parked = parked(session)?;
    let config = crate::http::config();

    Some(Banner {
        impersonator: Impersonator {
            id: parked.impersonator,
            name: parked.name,
        },
        started_at: crate::http::iso8601(parked.started_at).unwrap_or_default(),
        expires_at: crate::http::iso8601(parked.expires_at).unwrap_or_default(),
        stop_url: config
            .features
            .impersonation
            .then(|| crate::urls::url("/impersonate")),
    })
}

/// Why `impersonator` may not sign in as `user`, or `None` when they may, as
/// the PHP package's `Keyring::impersonationRefusal()`: `Disabled`,
/// `NoCallback`, `Myself` or `NotAllowed`, in that order. Like [`allows()`],
/// it doesn't ask what starting asks of the session too.
///
/// # Errors
///
/// Returns the application's error, from the closure or
/// [`AuthorizesImpersonation`](crate::AuthorizesImpersonation) it gave.
pub async fn refusal<U>(impersonator: &U, user: &U) -> laravel::Result<Option<ImpersonationRefusal>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    refusal_under(&crate::http::config(), impersonator, user).await
}

/// [`refusal()`] under this config.
pub(crate) async fn refusal_under<U>(
    config: &KeyringConfig,
    impersonator: &U,
    user: &U,
) -> laravel::Result<Option<ImpersonationRefusal>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    if !config.features.impersonation {
        return Ok(Some(ImpersonationRefusal::Disabled));
    }

    let actions = actions::of::<U>().await?;

    if !actions.has_impersonation_gate() {
        return Ok(Some(ImpersonationRefusal::NoCallback));
    }

    if impersonator.auth_id().to_i64()? == user.auth_id().to_i64()? {
        return Ok(Some(ImpersonationRefusal::Myself));
    }

    if !crate::verification::allows_sign_in(user, None).await? {
        return Ok(Some(ImpersonationRefusal::NotAllowed));
    }

    match actions.allows_impersonation(impersonator, user).await {
        Some(Ok(true)) => Ok(None),
        Some(Ok(false)) | None => Ok(Some(ImpersonationRefusal::NotAllowed)),
        Some(Err(error)) => Err(error),
    }
}

/// Whether `impersonator` may sign in as `user`, for a button that only
/// shows when they may, as the PHP package's
/// `Keyring::allowsImpersonation()`. Starting asks more: that the
/// impersonator isn't impersonating already, and is in a session Keyring
/// keeps track of.
///
/// # Errors
///
/// Returns the application's error, from the closure or
/// [`AuthorizesImpersonation`](crate::AuthorizesImpersonation) it gave.
pub async fn allows<U>(impersonator: &U, user: &U) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    Ok(refusal(impersonator, user).await?.is_none())
}

/// Sign the browser in as `user`, on behalf of `impersonator`, who is
/// signed in on it now, as the PHP package's `Impersonation::start()`.
///
/// The user's record is saved, and the start logged on both accounts,
/// before the browser changes hands, so a registry or a security log that
/// fails leaves the impersonator where they were: it never starts unlogged.
/// Handing the browser over that fails leaves them where they were too,
/// with the end logged after the start, as `failed`. A refusal is logged on
/// the impersonator's account, as `impersonation_refused`, and returned as
/// [`ImpersonationRefused`].
pub(crate) async fn start<U>(
    auth: &Auth<U>,
    session: &Session,
    request: &Request,
    impersonator: &U,
    user: &U,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = crate::http::config();
    let now = unix_now();
    let accounts = accounts::<U>().await?;
    let user_id = user.auth_id().to_i64()?.to_string();

    let refused = match parked(session) {
        Some(_) => Some(ImpersonationRefusal::Impersonating),
        None => refusal_under(&config, impersonator, user).await?,
    }
    .or_else(|| crate::http::carries_bearer(request).then_some(ImpersonationRefusal::Bearer));

    // Logged on whoever is impersonating, when someone is, rather than
    // the user they're signed in as.
    if let Some(reason) = refused {
        warn_if_not_set_up(reason);

        let by = match parked(session) {
            Some(parked) => accounts.find(&parked.impersonator).await?,
            None => None,
        };

        return Err(refuse(by.as_ref().unwrap_or(impersonator), &user_id, reason, None).await);
    }

    let impersonator_account = Account::of(impersonator, &config)?;
    let own_id = session.get::<String>(sessions::KEY);
    let encrypter = request.encrypter()?;
    let lifetime = seconds(config.impersonation.lifetime);
    let absolute = seconds(config.sessions.absolute);
    let user_account = Account::of(user, &config)?;

    // Under the impersonator's lock, so of two starts from one session that
    // both got this far, the second sees the first's record.
    let checked = sessions::holding(&impersonator_account, || async {
        // A start from a record an impersonation that hasn't ended already
        // parked: a copy of the session from before that start, or the
        // session a request sent alongside it wrote back. Only one runs at
        // a time, so this one is refused, and the other ends: whoever holds
        // it goes back, and a later start from here isn't refused for an
        // impersonation nobody can reach any more.
        if let Some(id) = &own_id
            && sessions::end_parked_by(id, now).await? > 0
        {
            return Ok(Err(ImpersonationRefusal::Impersonating));
        }

        let own = match &own_id {
            Some(id) => sessions::find(id).await?,
            None => None,
        };

        // Coming back takes a record to come back to.
        let Some(own) =
            own.filter(|own| own.is_active(now) && own.belongs_to(&impersonator_account))
        else {
            return Ok(Err(ImpersonationRefusal::Unregistered));
        };

        let (record, expires_at) = sessions::start_impersonation(
            &user_account,
            &impersonator_account,
            &own.id,
            &config.guard,
            now,
            now.saturating_add(lifetime),
            absolute,
        )
        .await?;

        laravel::Result::Ok(Ok((own, record, expires_at)))
    })
    .await?;

    let (own, record, expires_at) = match checked {
        Ok(started) => started,
        Err(reason) => return Err(refuse(impersonator, &user_id, reason, None).await),
    };
    let handle = handle(encrypter, &record);

    let parked = Parked {
        impersonator: impersonator_account.session_user_id(),
        kind: impersonator_account.session_kind.clone(),
        name: accounts.name(impersonator),
        session: own.id.clone(),
        handle: Some(handle.clone()),
        user: user_id.clone(),
        user_type: user_account.session_kind.clone(),
        remembered: crate::remember::marked(session),
        started_at: now,
        // When it really ends: no later than a session could last either.
        expires_at,
        password: password_hash(impersonator, encrypter),
        parked: assurance::pick(session),
        announced: false,
    };

    // Logged here rather than by a listener, ahead of the application's:
    // one of those that fails, sending an email say, can't leave it
    // unlogged. A start that can't be logged, or can't hand the browser
    // over, takes its record back, as nobody used the session. The browser
    // is put back as it was, and a start already logged is logged as ended,
    // so the log doesn't show it running on.
    let before = session.all();
    let mut logged = false;

    let handed_over = async {
        log_start(impersonator, user).await?;
        logged = true;

        switch_to(auth, session, user).await?;
        session.put(KEY, &parked);
        crate::auth_events::note_parked(Some(parked.clone())).await;
        security_log::note_impersonated(user_account.id).await;
        sessions::put_record(session, &record).await;
        crate::remember::bind(session, false);

        // The impersonated session's record, for `EndUnsavedSignIns` to end
        // if the session it's in can't be saved.
        if let Some(noted) = request.extension::<crate::login::SignInRecord>() {
            noted.note(&record);
        }

        laravel::Result::Ok(())
    }
    .await;

    if let Err(error) = handed_over {
        let _ = sessions::withdraw(&record).await;

        if logged {
            put_back(session, before);
            log_failed(impersonator, user).await;
        }

        return Err(error);
    }

    events::dispatch(events::ImpersonationStarted {
        impersonator: impersonator.clone(),
        user: user.clone(),
        handle,
    })
    .await
}

/// What [`impersonate()`] did.
#[must_use]
#[non_exhaustive]
pub enum ImpersonationStart {
    /// The browser is signed in as the user now.
    Started,
    /// Not yet: the impersonator's session has to prove more first, as
    /// `impersonation.requires_aal2` and `impersonation.fresh_for` ask.
    /// Answer the request with this: a `423` naming the confirm page (or a
    /// redirect to it for a page visit), with the confirm begun, or the
    /// `403` `enroll-first` for an impersonator who has nothing more to
    /// prove it with.
    StepUp(laravel::http::Response),
}

impl std::fmt::Debug for ImpersonationStart {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Started => formatter.write_str("Started"),
            Self::StepUp(response) => formatter
                .debug_tuple("StepUp")
                .field(&response.status())
                .finish(),
        }
    }
}

/// Sign the browser in as `user`, on behalf of whoever is signed in on it,
/// for a route of the application's own, as the PHP package's
/// `Keyring::impersonate()`: Keyring's `POST /impersonate/{user}` does the
/// same. Nothing the impersonator proved carries over, and the session
/// can't prove anything as the user.
///
/// It asks what Keyring's route asks first, `impersonation.requires_aal2`
/// and `impersonation.fresh_for`, and answers [`ImpersonationStart::StepUp`]
/// when the session falls short, starting nothing. A bearer request isn't
/// asked: it's refused as [`ImpersonationRefusal::Bearer`] straight away,
/// as on Keyring's route. Put it on a `POST` in
/// the `web` group, and list that route in `sessions.block`, as the PHP
/// package's `->block()`, so two starts sent at once take turns. Put
/// [`RefuseWhileImpersonating`](crate::http::RefuseWhileImpersonating) on
/// it too, for the answer Keyring's route gives a second start. Send
/// `Clear-Site-Data: "storage"` yourself, and answer an Inertia
/// visit with a full page load, as Keyring's routes do.
///
/// # Errors
///
/// [`ImpersonationRefused`], a `403`, when Keyring refuses it, logged on
/// the impersonator's account as `impersonation_refused`; a `401` for a
/// guest; and anything that fails on the way.
pub async fn impersonate<U>(
    auth: &Auth<U>,
    session: &Session,
    request: &Request,
    user: &U,
) -> laravel::Result<ImpersonationStart>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some(impersonator) = auth.user().await? else {
        return Err(laravel::abort_with(401, "Unauthenticated."));
    };

    // A second start while impersonating goes on to be refused, and logged,
    // as `impersonating`: a step-up would refuse it unlogged. So does one
    // over a bearer token, as `bearer`, rather than asking it to confirm
    // first.
    let accounts = accounts::<U>().await?;

    if !active(session)
        && !crate::http::carries_bearer(request)
        && let Some(answer) = (accounts.step_up)(request, session, &impersonator).await?
    {
        return Ok(ImpersonationStart::StepUp(answer));
    }

    start(auth, session, request, &impersonator, user).await?;

    Ok(ImpersonationStart::Started)
}

/// Stop impersonating, for a route of the application's own, as the PHP
/// package's `Keyring::stopImpersonating()`: Keyring's `DELETE
/// /impersonate` does the same. Returns the impersonator, back in their
/// own session on a new session ID, or `None` when that session had ended
/// and the browser was signed out instead. Check [`active()`] first: a
/// second stop, from a stale tab say, finds nobody being impersonated.
///
/// # Errors
///
/// When nobody is being impersonated, as the PHP package's
/// `LogicException`, and anything that fails on the way.
pub async fn stop_impersonating<U>(
    auth: &Auth<U>,
    session: &Session,
    request: &Request,
) -> laravel::Result<Option<U>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some(parked) = parked(session) else {
        return Err(laravel::Error::msg(
            "Nobody is being impersonated in this session.",
        ));
    };

    let current = match session.get::<String>(sessions::KEY) {
        Some(id) => sessions::find(&id).await?,
        None => None,
    };
    let user = auth.user().await?;

    let reason = end(
        Ending {
            auth,
            session,
            request,
            parked: Some(parked),
            current,
            user,
        },
        ImpersonationEndReason::Stopped,
    )
    .await?;

    if !returns(reason) {
        return Ok(None);
    }

    auth.user().await
}

/// Refuse starting as an ID nobody has: answered as one that may not be
/// impersonated, so the answer doesn't say which IDs have an account, and
/// logged as `not_found`, on whoever is impersonating when someone is.
pub(crate) async fn refuse_unknown<U>(
    session: &Session,
    impersonator: &U,
    id: &str,
) -> laravel::Result<laravel::Error>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let by = match parked(session) {
        Some(parked) => accounts::<U>().await?.find(&parked.impersonator).await?,
        None => None,
    };

    Ok(refuse(
        by.as_ref().unwrap_or(impersonator),
        id,
        ImpersonationRefusal::NotFound,
        Some(ImpersonationRefusal::NotAllowed),
    )
    .await)
}

/// Log a refused start on the impersonator's account, and return it as
/// `answered`: what was refused is answered the same however it was logged.
async fn refuse<U>(
    impersonator: &U,
    id: &str,
    reason: ImpersonationRefusal,
    answered: Option<ImpersonationRefusal>,
) -> laravel::Error
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    security_log::record_refusal(
        Entry::new("impersonation_refused")
            .user(impersonator)
            .meta("reason", reason.key())
            .meta("user", id.chars().take(64).collect::<String>()),
        None,
    )
    .await;

    laravel::Error::new(403, ImpersonationRefused(answered.unwrap_or(reason)))
}

/// Tell the developer, in the application's log, that a refusal was for
/// impersonation not being set up, which the answer doesn't say: a
/// forgotten `allow_impersonation_when()` looks like being turned down.
fn warn_if_not_set_up(refusal: ImpersonationRefusal) {
    let missing = match refusal {
        ImpersonationRefusal::Disabled => "features.impersonation is off",
        ImpersonationRefusal::NoCallback => {
            "KeyringServiceProvider::allow_impersonation_when() was never called"
        }
        _ => return,
    };

    tracing::warn!(
        target: "keyring",
        "Keyring refused an impersonation because it isn't set up: {missing}, so nobody may impersonate anyone. The answer is the same as for one that isn't allowed."
    );
}

/// Log the start on both accounts, each entry naming both: `role` says which
/// of them the entry's account was. In the table, both are written or
/// neither.
async fn log_start<U>(impersonator: &U, user: &U) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let (impersonator_id, user_id) = (
        impersonator.auth_id().to_i64()?.to_string(),
        user.auth_id().to_i64()?.to_string(),
    );
    let entry = |owner: &U, role: &str| {
        Entry::new("impersonation_started")
            .user(owner)
            .meta("impersonator", impersonator_id.clone())
            .meta("user", user_id.clone())
            .meta("role", role.to_owned())
    };
    let (first, second) = (
        entry(impersonator, "impersonator"),
        entry(user, "impersonated"),
    );

    laravel::db::transaction(async |_| {
        security_log::record_or_fail(first).await?;
        security_log::record_or_fail(second).await?;

        Ok(())
    })
    .await
}

/// Log the end of a start that was logged but couldn't hand the browser
/// over, on both accounts, as `failed`: the browser stayed the
/// impersonator's. `ImpersonationEnded` doesn't fire, as
/// `ImpersonationStarted` never did.
async fn log_failed<U>(impersonator: &U, user: &U)
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let ids = (
        impersonator
            .auth_id()
            .to_i64()
            .map(|id| id.to_string())
            .ok(),
        user.auth_id().to_i64().map(|id| id.to_string()).ok(),
    );

    for (owner, role) in [(impersonator, "impersonator"), (user, "impersonated")] {
        security_log::record(
            Entry::new("impersonation_ended")
                .user(owner)
                .meta("impersonator", ids.0.clone())
                .meta("user", ids.1.clone())
                .meta("reason", ImpersonationEndReason::Failed.key())
                .meta("returned", true)
                .meta("role", role),
        )
        .await;
    }
}

/// Put the browser back as it was before a start that failed handing it
/// over: the impersonator's session as it was, on the new session ID if it
/// got one. Nothing of the impersonation is left parked.
fn put_back(session: &Session, before: Map<String, Value>) {
    session.flush();

    for (key, value) in before {
        if key != "_token" {
            session.put(&key, value);
        }
    }
}

/// Hand the browser to another user, on a new session ID, with nothing of
/// what the session held for the last one: what it proved, the pending
/// sign ins and confirms, Laravel's password confirmation, and where the
/// intended redirect would send them, as the PHP package's `switchTo()`.
/// Wrapped in `auth_events::in_own_login` so Keyring's `Login` listener
/// doesn't register an extra session record over impersonation's own.
async fn switch_to<U: Authenticatable>(
    auth: &Auth<U>,
    session: &Session,
    user: &U,
) -> laravel::Result<()> {
    for key in ["keyring", "auth.password_confirmed_at", "url.intended"] {
        session.forget(key);
    }

    crate::auth_events::in_own_login(auth.login(user)).await
}

/// End the impersonation for a reason, and say what it ended for, as the
/// PHP package's `Impersonation::end()`. The impersonated session ends
/// whatever happens. For a reason that goes back, the browser goes back to
/// the impersonator's session, on a new session ID and record, as long as
/// that session and the impersonator are still good, at AAL1 at most.
/// Otherwise, or for a reason that doesn't, the browser is signed out and
/// the impersonator's session ends too.
///
/// Only the impersonation this browser started goes back: the guard still
/// signed in as the user it parked the impersonator's session for, and the
/// session still on the impersonated record that parked it, or on none.
/// Anything else signs out, as `Lost`.
///
/// Only one request ends an impersonation, however many of the browser's
/// find it over at once: the one that claims its end. The rest are signed
/// out quietly, as `Lost`, with nothing announced, logged or moved.
///
/// `parked` and `current` are what the request found before the guard
/// loaded `user`, which may have emptied the session. With no `user`, the
/// guard let them go: Laravel for Rust's guard signs a session out once the
/// user's password changes. When the user is still there and the session
/// is still on the impersonated record that parked the impersonator's, it's
/// still this browser's impersonation, ended by the password change as the
/// PHP package's revocation ends it, so it goes back.
pub(crate) struct Ending<'a, U: Authenticatable> {
    pub auth: &'a Auth<U>,
    pub session: &'a Session,
    pub request: &'a Request,
    pub parked: Option<Parked>,
    pub current: Option<Record>,
    pub user: Option<U>,
}

pub(crate) async fn end<U>(
    ending: Ending<'_, U>,
    mut reason: ImpersonationEndReason,
) -> laravel::Result<ImpersonationEndReason>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Ending {
        auth,
        session,
        request,
        parked,
        current,
        user,
    } = ending;
    let config = crate::http::config();
    let accounts = accounts::<U>().await?;
    let encrypter = request.encrypter()?;
    let now = unix_now();

    let target = match (&parked, &current) {
        (Some(parked), _) => accounts.load(&parked.user, Some(&parked.user_type)).await?,
        (None, Some(current)) => {
            accounts
                .load(&current.user_id, Some(&current.user_type))
                .await?
        }
        _ => None,
    };
    let user = match (user, &parked) {
        (Some(user), _) => Some(user),
        (None, Some(parked)) => match &target {
            Some(target) => {
                let account = Account::of(target, &config)?;

                current
                    .as_ref()
                    .is_some_and(|current| {
                        current.impersonator_session.as_deref() == Some(parked.session.as_str())
                            && current.belongs_to(&account)
                    })
                    .then(|| target.clone())
            }
            None => None,
        },
        (None, None) => None,
    };
    let impersonated = current.as_ref().filter(|current| current.is_impersonated());
    let impersonator = match (&parked, impersonated) {
        (Some(parked), _) => {
            accounts
                .load(&parked.impersonator, Some(&parked.kind))
                .await?
        }
        (None, Some(impersonated)) => {
            accounts
                .load(
                    impersonated.impersonator_id.as_deref().unwrap_or_default(),
                    impersonated.impersonator_type.as_deref(),
                )
                .await?
        }
        _ => None,
    };
    let own = parked
        .as_ref()
        .map(|parked| parked.session.clone())
        .or_else(|| impersonated.and_then(|record| record.impersonator_session.clone()));
    let handle = parked
        .as_ref()
        .and_then(|parked| parked.handle.clone())
        .or_else(|| impersonated.map(|record| self::handle(encrypter, record.origin())));

    let ours = match (&parked, &user) {
        (Some(parked), Some(user)) => {
            let account = Account::of(user, &config)?;

            account.session_user_id() == parked.user
                && account.session_kind == parked.user_type
                && current.as_ref().is_none_or(|current| {
                    current.impersonator_session.as_deref() == Some(parked.session.as_str())
                        && current.belongs_to(&account)
                })
        }
        _ => false,
    };

    let mut back = match (&parked, ours && returns(reason)) {
        (Some(parked), true) => {
            returnable(&config, parked, impersonator.as_ref(), encrypter).await?
        }
        _ => None,
    };

    if back.is_none() && returns(reason) {
        reason = if ours {
            ImpersonationEndReason::ImpersonatorSessionEnded
        } else {
            ImpersonationEndReason::Lost
        };
    }

    if back.is_some()
        && let Some(parked) = &parked
        && ends_coming_back(&config, parked)
    {
        back = None;
        reason = ImpersonationEndReason::ImpersonatorSessionEnded;
    }

    // A sign out signs the browser out, whatever ended the impersonation on
    // its way: it never goes back.
    let signing_out = signs_out(request, &config);

    if back.is_some() && signing_out {
        back = None;
        reason = ImpersonationEndReason::SignedOut;
    }

    if let Some(current) = &current {
        sessions::end(&current.id, EndReason::ImpersonationEnded, now).await?;
    }

    let expires_at = parked
        .as_ref()
        .map(|parked| parked.expires_at)
        .or_else(|| current.as_ref().map(|current| current.expires_at))
        .unwrap_or(now);

    // Another request ended it first. This request's copy of the session
    // is a stale one, so it's emptied, to be signed out rather than end it
    // again, and nothing else is touched, "remember me" cookies included.
    // When the other request claimed it just now, its answer may still be
    // on its way, and hands the browser the session it goes on with, so
    // this one's session cookie isn't sent: it may reach the browser after
    // the other's, and would sign the browser out. Its old ID was
    // destroyed, so the browser holding it on until the other answer
    // arrives leads nowhere. A copy sent later gets the new, empty session,
    // so a browser that never got the other answer isn't left on one that
    // keeps ending.
    if !claim(handle.as_deref(), expires_at, encrypter).await {
        session.forget(KEY);
        crate::auth_events::note_parked(None).await;
        session.invalidate()?;

        if let Some(cookie) = request.extension::<crate::remember::LeaveAlone>() {
            cookie.leave();
        }

        // That one may have gone back. A sign out still signs out: the
        // session it went back to ends too.
        if signing_out && let Some(own) = &own {
            end_where_it_went(own, impersonator.as_ref(), &config).await?;
        }

        if !signing_out
            && let Some(handle) = handle.as_deref()
            && let Some(left) = request.extension::<LeftToAnother>()
            && claimed_just_now(handle, left.started, encrypter).await
        {
            left.leave();
        }

        return Ok(ImpersonationEndReason::Lost);
    }

    // Nobody is going back to it, so it ends with the browser. A registry
    // that fails leaves the end for the next request to claim.
    if back.is_none()
        && let Some(own) = &own
        && let Err(error) = end_parked(own, impersonator.as_ref(), encrypter).await
    {
        unclaim(handle.as_deref(), encrypter).await;

        return Err(error);
    }

    session.forget(KEY);
    crate::auth_events::note_parked(None).await;

    // It has ended by now, whatever happens next, so it's announced, and
    // logged, even when signing out or moving the record fails. Once only:
    // a sign-out the registry failed announced it.
    let announce = (impersonator.is_some() || target.is_some())
        && !parked.as_ref().is_some_and(|parked| parked.announced);

    let outcome = match (back, &parked) {
        (Some((impersonator, own)), Some(parked)) => {
            go_back(auth, session, request, &config, &impersonator, &own, parked)
                .await
                .map(|()| true)
        }
        _ => sign_out_browser(auth, session, EndReason::ImpersonationEnded, now)
            .await
            .map(|()| false),
    };

    if announce {
        let announced = events::dispatch(events::ImpersonationEnded {
            impersonator,
            user: target,
            reason,
            returned: matches!(outcome, Ok(true)),
            handle,
        })
        .await;

        outcome?;
        announced?;
    } else {
        outcome?;
    }

    Ok(reason)
}

/// Whether an impersonation that ends for `reason` goes back to the
/// impersonator's session, when that's still good.
pub(crate) fn returns(reason: ImpersonationEndReason) -> bool {
    matches!(
        reason,
        ImpersonationEndReason::Stopped
            | ImpersonationEndReason::Expired
            | ImpersonationEndReason::Revoked
    )
}

/// Go back to the impersonator's own session: on a new session ID, with
/// what it proved put back at AAL1 at most and none of it fresh, and on a
/// new record, so a copy of the session from while impersonating finds the
/// one it parked ended. The browser's "remember me" moves with it. A
/// failure ends the impersonator's session too and signs the browser out,
/// rather than leaving it signed in on a record a copy could come back to.
async fn go_back<U>(
    auth: &Auth<U>,
    session: &Session,
    request: &Request,
    config: &KeyringConfig,
    impersonator: &U,
    own: &Record,
    parked: &Parked,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let encrypter = request.encrypter()?;
    let now = unix_now();
    let account = Account::of(impersonator, config)?;

    let went_back = async {
        switch_to(auth, session, impersonator).await?;
        let level = restore(session, config, catch_up(config, parked.parked.clone()).0).await?;
        sessions::put_record(session, &own.id).await;
        crate::remember::bind(session, parked.remembered);

        let contested = sessions::rotate(&account, session, now).await?;
        crate::http::contested(impersonator, contested, encrypter).await?;

        if let Some(id) = session.get::<String>(sessions::KEY) {
            sessions::set_assurance(&id, level).await?;

            if let Some(noted) = request.extension::<crate::login::SignInRecord>() {
                noted.note(&id);
            }
        }

        laravel::Result::Ok(())
    }
    .await;

    if let Err(error) = went_back {
        let _ = end_parked(&own.id, Some(impersonator), encrypter).await;
        let _ = sign_out_browser(auth, session, EndReason::ImpersonationEnded, now).await;

        return Err(error);
    }

    Ok(())
}

/// Put back what the impersonator's session had parked, at AAL1 at most
/// and none of it fresh, and return the level it's back at, as the PHP
/// package's `restore()`. The level the session signed in at stays as it
/// was: only `sessions.end_on_lapse` reads it, and there a session that
/// signed in above AAL1 doesn't come back ([`ends_coming_back`]).
async fn restore(
    session: &Session,
    config: &KeyringConfig,
    parked: Map<String, Value>,
) -> laravel::Result<u8> {
    for (key, value) in parked {
        session.put(&key, value);
    }

    assurance::never_recent(session);
    assurance::lower_to_aal1(session);

    assurance::level(session, config).await
}

/// What the impersonator's session parked, noted for a request now by the
/// rules their own session goes by: a level whose idle limit passed since
/// the last request has lapsed. With why the level it signed in at no
/// longer holds, under `sessions.end_on_lapse`.
fn catch_up(
    config: &KeyringConfig,
    parked: Map<String, Value>,
) -> (Map<String, Value>, Option<&'static str>) {
    let scratch = Scratch::of(parked);
    assurance::touch(&scratch, config);
    let lapse = assurance::lapse(&scratch, config);

    (scratch.into_parked(), lapse)
}

/// Whether coming back would end the impersonator's session where it
/// stands: under `sessions.end_on_lapse`, a session doesn't outlive the
/// level it signed in at, and it comes back at AAL1 at most.
fn ends_coming_back(config: &KeyringConfig, parked: &Parked) -> bool {
    let scratch = Scratch::of(catch_up(config, parked.parked.clone()).0);
    assurance::lower_to_aal1(&scratch);

    assurance::lapse(&scratch, config).is_some()
}

/// The impersonator and their session, when the browser can go back to it:
/// the record is still good and theirs, they may still sign in, with no
/// password change they're held for, their password is the one they had
/// when it started, and, under `sessions.end_on_lapse`, the level it signed
/// in at hasn't lapsed.
async fn returnable<U>(
    config: &KeyringConfig,
    parked: &Parked,
    impersonator: Option<&U>,
    encrypter: &laravel::crypt::Encrypter,
) -> laravel::Result<Option<(U, Record)>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some(impersonator) = impersonator else {
        return Ok(None);
    };
    let Some(own) = sessions::find(&parked.session).await? else {
        return Ok(None);
    };
    let now = unix_now();
    let account = Account::of(impersonator, config)?;

    if !own.is_active(now)
        || own.idled_out(now, Idle::of(config))
        || !own.belongs_to(&account)
        || !crate::verification::allows_sign_in(impersonator, None).await?
        || crate::passwords::requires_password_change(impersonator).await?
        || password_hash(impersonator, encrypter) != parked.password
        || catch_up(config, parked.parked.clone()).1.is_some()
    {
        return Ok(None);
    }

    Ok(Some((impersonator.clone(), own)))
}

/// A keyed hash of the impersonator's password hash, as the PHP package
/// compares the one Laravel's `auth.session` middleware keeps: any change,
/// a rehash too, is a change. `None` without a password.
fn password_hash<U: Authenticatable>(
    user: &U,
    encrypter: &laravel::crypt::Encrypter,
) -> Option<String> {
    let hash = user.auth_password()?;
    let key = encrypter.keys().next()?;

    Some(sessions::keyed_hash(
        key,
        "impersonation-password",
        hash.as_str(),
    ))
}

/// End the impersonator's parked session, where it is now, as the PHP
/// package's `endParked()`. A record that moved on without being revoked
/// was carried on by "remember me": the impersonator's cookies were used in
/// another browser while this one impersonated. That's a cookie used twice,
/// so the session ends where it moved to, and the reuse is said. Otherwise
/// the record itself ends. Decided under the owner's lock and holding the
/// user's row, so a resume on the PHP side landing at the same moment is
/// followed rather than left open ([`sessions::end_unless_carried_on`]).
async fn end_parked<U>(
    id: &str,
    impersonator: Option<&U>,
    encrypter: &laravel::crypt::Encrypter,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let now = unix_now();

    let Some(impersonator) = impersonator else {
        sessions::end(id, EndReason::ImpersonationEnded, now).await?;

        return Ok(());
    };

    let config = crate::http::config();
    let account = Account::of(impersonator, &config)?;

    let carried_on =
        sessions::end_unless_carried_on(&account, id, EndReason::ImpersonationEnded, now).await?;

    // Outside the lock, which saying the reuse takes again to follow it.
    if let Some(carried_on) = carried_on {
        let said = crate::http::reused(
            impersonator,
            &account,
            &carried_on,
            Idle::of(&config),
            encrypter,
        )
        .await?;

        crate::http::say(said).await?;
    }

    Ok(())
}

/// Sign the browser out of the impersonation, and only this browser: its
/// record ends for `reason`, and `Auth::logout_current_device` forgets
/// Laravel for Rust's remember cookie and empties the session on a new ID
/// without changing anyone's remember token.
pub(crate) async fn sign_out_browser<U: Authenticatable>(
    auth: &Auth<U>,
    session: &Session,
    reason: EndReason,
    now: i64,
) -> laravel::Result<()> {
    let ended = match session.get::<String>(sessions::KEY) {
        Some(id) => sessions::end(&id, reason, now).await.map(|_| ()),
        None => Ok(()),
    };
    crate::auth_events::note_record(None).await;

    let logged_out = crate::auth_events::in_own_logout(auth.logout_current_device()).await;

    ended.and(logged_out)
}

/// The browser is being signed out while it impersonates, as the PHP
/// package's `signedOut()`: the impersonator's parked session ends with it,
/// as nobody can come back to it now, and `ImpersonationEnded` fires, once.
/// When the parked session can't be ended, the impersonator's remember
/// token is changed instead, as the browser's cookies are theirs, and the
/// failure is returned.
///
/// Returns whether the session was impersonating, so the caller signs out
/// only this browser.
pub(crate) async fn signed_out<U>(session: &Session, request: &Request) -> laravel::Result<bool>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let Some(parked) = parked(session) else {
        return Ok(false);
    };

    signed_out_of::<U>(parked, session, request.encrypter()?).await?;

    Ok(true)
}

/// [`signed_out`], for what was parked as the request came in: the
/// application's own `Auth::logout()` has emptied the session by the time
/// the session middleware finds it was signed out, as the PHP package's
/// `parked($request, orNoted: true)` reads what the request noted.
pub(crate) async fn signed_out_of<U>(
    mut parked: Parked,
    session: &Session,
    encrypter: &laravel::crypt::Encrypter,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let accounts = accounts::<U>().await?;
    let impersonator = accounts
        .load(&parked.impersonator, Some(&parked.kind))
        .await?;
    let user = accounts.load(&parked.user, Some(&parked.user_type)).await?;
    let announce = !parked.announced && (impersonator.is_some() || user.is_some());
    let ended = |impersonator: Option<U>, user: Option<U>| events::ImpersonationEnded {
        impersonator,
        user,
        reason: ImpersonationEndReason::SignedOut,
        returned: false,
        handle: parked.handle.clone(),
    };

    if let Err(error) = end_parked(&parked.session, impersonator.as_ref(), encrypter).await {
        if let Some(impersonator) = impersonator.clone() {
            let _ = (accounts.cycle)(impersonator).await;
        }

        if announce {
            let event = ended(impersonator, user);
            parked.announced = true;
            session.put(KEY, &parked);
            crate::auth_events::note_parked(Some(parked.clone())).await;

            events::dispatch(event).await?;
        }

        return Err(error);
    }

    session.forget(KEY);
    crate::auth_events::note_parked(None).await;

    if !announce {
        return Ok(());
    }

    // Whoever else finds it over, a stale copy of the session say, leaves
    // it to this one: it's announced once, not again as lost.
    if claim(parked.handle.as_deref(), parked.expires_at, encrypter).await {
        return events::dispatch(ended(impersonator, user)).await;
    }

    // Another request ended it first, a stop say, and may have gone back.
    // The browser may keep that one's session cookie, so the session it
    // went back to ends too: a sign out signs out.
    end_where_it_went(
        &parked.session,
        impersonator.as_ref(),
        &crate::http::config(),
    )
    .await
}

/// Why the impersonation this request is part of has to end now, if it
/// does, as the PHP package's `ending()`. Asked by the session middleware
/// on every request, in place of its own checks. Who may impersonate whom is
/// asked again each time, so an impersonator who loses the right, or a user
/// the application protects since, ends it on the next request. An answer
/// that fails counts as a no, and is reported.
pub(crate) async fn ending<U>(
    config: &KeyringConfig,
    encrypter: &laravel::crypt::Encrypter,
    parked: Option<&Parked>,
    record: Option<&Record>,
    user: &U,
) -> laravel::Result<Option<ImpersonationEndReason>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let account = Account::of(user, config)?;
    let idle = Idle::of(config);
    let now = unix_now();

    let (Some(parked), Some(record)) = (parked, record) else {
        return Ok(Some(ImpersonationEndReason::Revoked));
    };

    if record.impersonator_session.as_deref() != Some(parked.session.as_str())
        || !record.belongs_to(&account)
        || record.replaced_by.is_some()
        || (record.revoked_at.is_some() && !record.timed_out(idle))
        || !crate::verification::allows_sign_in(user, None).await?
    {
        return Ok(Some(ImpersonationEndReason::Revoked));
    }

    let impersonator = accounts::<U>()
        .await?
        .load(&parked.impersonator, Some(&parked.kind))
        .await?;

    if let Some(impersonator) = &impersonator {
        let allowed = match refusal_under(config, impersonator, user).await {
            Ok(refused) => refused.is_none(),
            Err(error) => {
                laravel::report(error);
                false
            }
        };

        if !allowed {
            return Ok(Some(ImpersonationEndReason::Revoked));
        }
    }

    if now >= parked.expires_at || !record.is_active(now) || record.idled_out(now, idle) {
        return Ok(Some(ImpersonationEndReason::Expired));
    }

    if returnable(config, parked, impersonator.as_ref(), encrypter)
        .await?
        .is_none()
    {
        return Ok(Some(ImpersonationEndReason::ImpersonatorSessionEnded));
    }

    Ok(None)
}

/// Note activity on the impersonated session and on the impersonator's, so
/// the one they'll come back to doesn't idle out while they're busy, nor
/// what it proved: the impersonator is using the browser all along. The
/// records at most once a minute, as for any session; what it proved on
/// every request, lapsing a level whose idle limit passed since the last.
pub(crate) async fn touch(
    config: &KeyringConfig,
    session: &Session,
    record: &Record,
    mut parked: Parked,
) -> laravel::Result<()> {
    let now = unix_now();

    if now - record.last_activity_at >= 60 {
        sessions::touch(&record.id, now).await?;

        if let Some(own) = &record.impersonator_session {
            sessions::touch(own, now).await?;
        }
    }

    parked.parked = catch_up(config, parked.parked).0;
    session.put(KEY, &parked);
    crate::auth_events::note_parked(Some(parked)).await;

    Ok(())
}

/// Who is in an impersonated session, as the user's sessions list shows
/// them: by name only, as the user has no use for the impersonator's ID.
/// `None` for one nobody else is in, or whose impersonator is gone.
pub(crate) async fn describe<U>(record: &Record) -> laravel::Result<Option<Value>>
where
    U: Authenticatable,
{
    let Some(id) = &record.impersonator_id else {
        return Ok(None);
    };
    let accounts = accounts::<U>().await?;

    Ok(accounts
        .load(id, record.impersonator_type.as_deref())
        .await?
        .map(|impersonator| serde_json::json!({ "name": accounts.name(&impersonator) })))
}

/// Claim the end of the impersonation with this handle for this request,
/// returning whether it's this one's: only the first request to ask is
/// given it. Kept in the cache, as Keyring's other one-time claims are, for
/// as long as the impersonation had left and a session lasts after that. A
/// cache that fails, or an impersonation with no handle, counts as this
/// one's: a second entry in the log does less harm than none.
async fn claim(
    handle: Option<&str>,
    expires_at: i64,
    encrypter: &laravel::crypt::Encrypter,
) -> bool {
    let Some(handle) = handle else {
        return true;
    };
    let lifetime = laravel::config().session.lifetime.as_secs();
    let lasts = u64::try_from((expires_at - unix_now()).max(0))
        .unwrap_or_default()
        .saturating_add(lifetime)
        .saturating_add(60);

    laravel::cache::add(
        &claim_key(handle, encrypter),
        unix_now(),
        Duration::from_secs(lasts),
    )
    .await
    .unwrap_or(true)
}

/// Whether the end of the impersonation with this handle was claimed no
/// more than a few seconds ([`CLAIMED_WITHIN`]) before the request
/// `started`, so the request that claimed it may still be on its way to
/// the browser, as the PHP package's `claimedJustNow()`. A claim time ahead
/// of the clock by more than a second, or anything but a time, counts as
/// no answer.
async fn claimed_just_now(
    handle: &str,
    started: i64,
    encrypter: &laravel::crypt::Encrypter,
) -> bool {
    laravel::cache::get::<i64>(&claim_key(handle, encrypter))
        .await
        .ok()
        .flatten()
        .is_some_and(|at| at <= unix_now() + 1 && started < at + CLAIMED_WITHIN)
}

/// Whether the request signs the browser out: Keyring's `POST /logout`, or
/// a request that matched one of the application's routes, at a path
/// `impersonation.sign_out_routes` lists (a trailing `*` matching the rest),
/// with any method but `GET`, `HEAD` or `OPTIONS` in any case, as the PHP
/// package's `signsOut()`: a page load never signs out, nor a link from
/// another site.
fn signs_out(request: &Request, config: &KeyringConfig) -> bool {
    use laravel::http::Method;

    let method = request.method().as_str();
    if ["GET", "HEAD", "OPTIONS"]
        .iter()
        .any(|safe| method.eq_ignore_ascii_case(safe))
    {
        return false;
    }
    let Some(route) = request.current_route() else {
        return false;
    };
    if request.method() == Method::POST
        && crate::urls::is_route(
            route.uri(),
            route.handler(),
            &crate::urls::path_in(&config.prefix, "/logout"),
        )
    {
        return true;
    }

    let path = request.path();
    config
        .impersonation
        .sign_out_routes
        .iter()
        .filter(|route| !route.is_empty())
        .any(|route| match route.strip_suffix('*') {
            Some(prefix) => path.starts_with(prefix),
            None => path == route,
        })
}

/// End the session the impersonator's parked one has become by now, where
/// another request went back to it, for a sign out that lost the end to
/// that request, as the PHP package's `endWhereItWent()`: the browser may
/// keep that one's session cookie. Under the impersonator's lock, so a move
/// still on its way lands first and is followed, or finds its record ended.
async fn end_where_it_went<U>(
    own: &str,
    impersonator: Option<&U>,
    config: &KeyringConfig,
) -> laravel::Result<()>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let now = unix_now();

    match impersonator {
        Some(impersonator) => {
            if let Some(parked) = sessions::find(own).await? {
                sessions::end_latest(
                    &Account::of(impersonator, config)?,
                    &parked,
                    EndReason::LoggedOut,
                    now,
                )
                .await?;
            }
        }
        None => {
            if let Some(latest) = sessions::latest(own).await? {
                sessions::end(&latest.id, EndReason::LoggedOut, now).await?;
            }
        }
    }

    Ok(())
}

/// Give up a claim this request couldn't see through, so the next request
/// that finds the impersonation over ends it.
async fn unclaim(handle: Option<&str>, encrypter: &laravel::crypt::Encrypter) {
    if let Some(handle) = handle {
        let _ = laravel::cache::forget(&claim_key(handle, encrypter)).await;
    }
}

fn claim_key(handle: &str, encrypter: &laravel::crypt::Encrypter) -> String {
    let key = encrypter.keys().next().unwrap_or_default();

    format!(
        "keyring:impersonation-ended:{}",
        sessions::keyed_hash(key, "impersonation-ends", handle)
    )
}

/// The record's handle, as a page knows it.
fn handle(encrypter: &laravel::crypt::Encrypter, origin: &str) -> String {
    sessions::handles(encrypter, origin)
        .into_iter()
        .next()
        .unwrap_or_default()
}

fn seconds(duration: Duration) -> i64 {
    i64::try_from(duration.as_secs()).unwrap_or(i64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refusals_are_logged_as_the_php_package_names_them() {
        assert_eq!(ImpersonationRefusal::Myself.key(), "self");
        assert_eq!(ImpersonationRefusal::NoCallback.key(), "no_callback");
        assert_eq!(ImpersonationRefusal::NotFound.key(), "not_found");
        assert_eq!(ImpersonationRefusal::Unregistered.key(), "unregistered");
        assert_eq!(ImpersonationRefusal::Bearer.key(), "bearer");
    }

    #[test]
    fn only_stopping_running_out_and_revoking_go_back() {
        assert!(returns(ImpersonationEndReason::Stopped));
        assert!(returns(ImpersonationEndReason::Expired));
        assert!(returns(ImpersonationEndReason::Revoked));
        assert!(!returns(ImpersonationEndReason::Lost));
        assert!(!returns(ImpersonationEndReason::SignedOut));
        assert!(!returns(ImpersonationEndReason::ImpersonatorSessionEnded));
    }

    // Only a request one of the application's routes matched signs out: a
    // listed path, or Keyring's `/logout`, with no route matched doesn't.
    #[test]
    fn a_request_no_route_matched_doesnt_sign_out() {
        let mut config = KeyringConfig::default();
        config.impersonation.sign_out_routes = vec!["/own/*".into()];

        for path in ["/own/nowhere", "/logout"] {
            let request = Request::from_http(
                laravel::axum::http::Request::builder()
                    .method("POST")
                    .uri(path)
                    .body(laravel::axum::body::Body::empty())
                    .unwrap(),
            );

            assert!(request.current_route().is_none());
            assert!(!signs_out(&request, &config), "POST {path} signs out");
        }
    }

    #[test]
    fn the_parked_state_reads_back_as_it_was_written() {
        let parked = Parked {
            impersonator: "1".into(),
            kind: "sqlite:users".into(),
            name: Some("Ada".into()),
            session: sessions::new_id(),
            handle: Some("h".into()),
            user: "2".into(),
            user_type: "sqlite:users".into(),
            remembered: true,
            started_at: 10,
            expires_at: 3_610,
            password: None,
            parked: Map::new(),
            announced: false,
        };
        let value = serde_json::to_value(&parked).unwrap();

        assert_eq!(value["type"], "sqlite:users");
        assert_eq!(
            serde_json::from_value::<Parked>(value).unwrap().session,
            parked.session
        );
    }
}
