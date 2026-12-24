//! Signing someone in from a route of the application's own, as the PHP
//! package's `Keyring::attempt()` and `SignIn::as()`: a provider's callback
//! of its own, say, once [`sso::complete()`](crate::sso::complete) has
//! brought an identity back.
//!
//! [`attempt()`] runs a sign in as Keyring's own routes run it: the rate
//! limits, the pipeline (with the application's own steps), risk, and the
//! policy, which may ask for a further factor on the challenge page.
//! [`as_user()`] signs in someone who just proved something outside the
//! pipeline, such as a new account the application created. Both finish
//! where every one of Keyring's sign ins finishes: the session's record,
//! the device, "remember me", the events, the security log and the new
//! device email.

use std::future::Future;
use std::pin::Pin;

use laravel::auth::{Auth, Authenticatable, UserProvider};
use laravel::http::{IntoResponse, Request, Response};
use laravel::session::Session;
use serde_json::Value;

use crate::login::authenticators::{self, Authenticator};
use crate::login::{self, Factor, Proof, attempts};
use crate::sso::Identity;
use crate::user::IntegerId;

/// What [`attempt()`] signs someone in with, as the factor the PHP
/// package's `Keyring::attempt()` is given. Only a factor that can start a
/// sign in can.
#[derive(Clone)]
#[allow(clippy::large_enum_variant)]
#[non_exhaustive]
pub enum SignInWith {
    /// The username and password the request sent, with `remember` (and
    /// `trust`), read as `POST /login` reads them, the PHP package's
    /// `password` factor.
    Password,
    /// The passkey's answer the request sent, to the options `GET
    /// /login/passkey/options` gave, read as `POST /login/passkey` reads
    /// it.
    Passkey,
    /// Whoever linked the account at the provider an identity names, as
    /// Keyring's own callback signs them in: the PHP package's `sso` factor
    /// with the identity on the request under `SingleSignOn::IDENTITY`. An
    /// account nobody linked is refused as a wrong password is. `remember`
    /// is "remember me", which the PHP package reads from the request's
    /// `remember`: say it here, from data the application kept with
    /// [`sso::start()`](crate::sso::start), say.
    Sso { identity: Identity, remember: bool },
    /// The primary factor with this key, read from the request as `POST
    /// /login/{key}` reads it: a first factor of the application's own
    /// ([`crate::primary`]), such as a partner's callback whose token the
    /// request carries, as the PHP package's `Keyring::attempt($request,
    /// 'partner')`. `password` and `passkey` sign in as above. A `404` for
    /// a factor that can't start a sign in, or that this application
    /// doesn't have.
    Factor(String),
}

impl std::fmt::Debug for SignInWith {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Password => formatter.write_str("Password"),
            Self::Passkey => formatter.write_str("Passkey"),
            Self::Sso { identity, remember } => formatter
                .debug_struct("Sso")
                .field("provider", &identity.provider)
                .field("remember", remember)
                .finish_non_exhaustive(),
            Self::Factor(key) => formatter.debug_tuple("Factor").field(key).finish(),
        }
    }
}

/// Start a sign in from a route of the application's own, as the PHP
/// package's `Keyring::attempt()`. It runs what Keyring's own route for the
/// factor runs (the rate limits, the pipeline, risk and the policy), so a
/// user with a second factor is still asked for it, and answers as that
/// route would: signed in (a redirect to where they were going, or the
/// JSON with the "was this you?" alerts), or on to the challenge (a `202`
/// for JSON, or a redirect to the challenge page).
///
/// A browser someone is already signed in on is sent `home`, as Keyring's
/// own routes send it. Put the route behind Laravel for Rust's `guest`
/// middleware, as the PHP package's example does. A sign in that was half
/// done in this browser is over before this one starts.
///
/// # Errors
///
/// A refusal is an error, as the PHP package throws a
/// `ValidationException`: a `422` with the message on the username field
/// for a wrong answer or an account nobody linked (or on `credential` for a
/// passkey, and on a first factor of the application's own's first
/// identifying field, else its error key), which
/// sends a browser back with it, and a `429` for a lockout. Turn it into a
/// redirect of your own where the request came from elsewhere, such as a
/// provider. Anything that fails on the way is returned too.
pub async fn attempt<U>(
    auth: &Auth<U>,
    session: &Session,
    request: &Request,
    with: SignInWith,
) -> laravel::Result<Response>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = crate::http::config();

    if auth.check().await? {
        return Ok(crate::http::home(&config).into_response());
    }

    // A refusal sends a browser back whatever its status, as on Keyring's
    // own routes, where `SecurityHeaders` notes this: a lockout's `429`
    // would otherwise reach a browser bare.
    if laravel::context::Context::current().is_some() {
        laravel::context::add_hidden(crate::http::BROWSER, !request.expects_json());
    }

    // As the PHP package's `attempt()` forgets the pending login first.
    attempts::forget(session);

    let sign_ins = laravel::container::resolve::<SignIns<U>>().await?;

    (sign_ins.attempt)(auth, session, request, with).await
}

/// What a sign in [`as_user()`] proved, as the PHP package's
/// `Verification::of()` makes one of an authenticator: proved now, as its
/// factor says.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Verified(Proving);

#[derive(Debug, Clone, PartialEq, Eq)]
enum Proving {
    Password,
    Authenticator(String),
}

impl Verified {
    /// The user's password, as Keyring's registration counts choosing one.
    pub fn password() -> Self {
        Self(Proving::Password)
    }

    /// One of the user's sign-in methods, by its ID: the link
    /// [`sso::link_new_account()`](crate::sso::link_new_account) returns,
    /// say.
    pub fn authenticator(id: impl Into<String>) -> Self {
        Self(Proving::Authenticator(id.into()))
    }
}

/// Sign in a user who just proved something outside the pipeline, as the
/// PHP package's `SignIn::as()`: an account the application created at
/// sign up, with what creating it proved. Nothing more is asked of them:
/// neither the policy nor risk runs, so never use it for an existing
/// account, which signs in with [`attempt()`] and its second factor.
///
/// It signs in as every one of Keyring's sign ins does: the session moves
/// to a new ID, the browser's device is recorded, the session is recorded
/// in the registry at the level `verified` reaches (each proved now, and
/// counting as a fresh verification, as the PHP package's
/// `Verification::of()` makes them, whatever the provider's freshness),
/// "remember me" when `remember`, and `Authenticated`, the security log,
/// and `NewDeviceSignedIn` with its email. Returns the "was this you?"
/// alerts, which it also flashes as `keyring.alerts`. `RequireEnrollment`
/// then sends the user to `enrollment_url` until they have the second
/// factor it asks for.
///
/// # Errors
///
/// A `422` on the username field, as a wrong password would be, for a user
/// who may not sign in here (an unverified address where registration
/// hides who has an account); an error when
/// something in `verified` isn't one of the user's sign-in methods, the
/// password included; [`Impersonating`], a `403`, while the browser is
/// impersonating someone (stop that first); a `422` as for a wrong
/// password, with the browser signed out, when the user's password or
/// address changed, or a method in `verified` was taken off, while it
/// signed in; and anything that fails on the way, after which the browser
/// is signed out.
pub async fn as_user<U>(
    auth: &Auth<U>,
    session: &Session,
    request: &Request,
    user: &U,
    verified: &[Verified],
    remember: bool,
) -> laravel::Result<Vec<Value>>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    let config = crate::http::config();

    // Keyring's sign in doesn't hand back an impersonator's parked session,
    // so it isn't left for the next request to go back to.
    if crate::impersonation::active(session) {
        return Err(laravel::Error::new(403, Impersonating));
    }

    let held = authenticators::load(
        &config,
        user.auth_id().to_i64()?,
        crate::passwords::has_password(user),
    )
    .await?;
    let proved = verified
        .iter()
        .map(|verified| {
            let found = held.iter().find(|authenticator| match &verified.0 {
                Proving::Password => authenticator.factor == Factor::Password,
                Proving::Authenticator(id) => !authenticator.is_virtual() && authenticator.id == *id,
            });

            match found {
                Some(authenticator) if authenticator.usable() => Ok(proof_of(authenticator, &config)),
                _ => Err(laravel::Error::msg(format!(
                    "Keyring can't sign the user in with {verified:?}: it isn't one of their sign-in methods."
                ))),
            }
        })
        .collect::<laravel::Result<Vec<Proof>>>()?;

    attempts::forget(session);

    login::complete(
        auth,
        session,
        request,
        &config,
        user,
        &proved,
        login::Ticked {
            remember,
            trust: false,
        },
    )
    .await
}

/// [`as_user()`] refused a browser that's impersonating someone: a `403`,
/// answered as Keyring's own routes answer anything they refuse while
/// impersonating, with the `impersonating` status for a JSON client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Impersonating;

impl std::fmt::Display for Impersonating {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(crate::http::IMPERSONATING)
    }
}

impl std::error::Error for Impersonating {}

/// What proving it now proves, as the PHP package's `Verification::of()`:
/// its factor's categories and the rest, at no earlier time than now, so a
/// link whose provider's sign ins are never fresh still counts as fresh
/// here, where the account didn't exist until this request.
fn proof_of(authenticator: &Authenticator, config: &crate::KeyringConfig) -> Proof {
    Proof {
        authenticated_at: None,
        ..crate::login::keyring::verified(authenticator, None, config)
    }
    .proved_now()
}

type Boxed<'a, T> = Pin<Box<dyn Future<Output = laravel::Result<T>> + Send + 'a>>;

/// [`attempt()`] through the user provider that finds the users `U`, which
/// the provider registers for its user type, so a route of the
/// application's own needs only its `Auth`.
pub(crate) struct SignIns<U: Authenticatable> {
    attempt: for<'a> fn(&'a Auth<U>, &'a Session, &'a Request, SignInWith) -> Boxed<'a, Response>,
}

impl<U: Authenticatable> Clone for SignIns<U> {
    fn clone(&self) -> Self {
        Self {
            attempt: self.attempt,
        }
    }
}

impl<U> SignIns<U>
where
    U: Authenticatable,
    U::Id: IntegerId,
{
    pub(crate) fn of<P: UserProvider<User = U>>() -> Self {
        Self {
            attempt: attempt_with::<P>,
        }
    }
}

fn attempt_with<'a, P>(
    auth: &'a Auth<P::User>,
    session: &'a Session,
    request: &'a Request,
    with: SignInWith,
) -> Boxed<'a, Response>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    Box::pin(async move {
        let users = laravel::container::resolve::<P>().await?;

        match with {
            SignInWith::Password => {
                crate::http::sign_in_with_password::<P>(auth, &*users, session, request).await
            }
            SignInWith::Passkey => {
                crate::http::sign_in_with_passkey::<P>(auth, &*users, session, request).await
            }
            SignInWith::Sso { identity, remember } => {
                let config = crate::http::config();

                if !config.features.sso {
                    return Err(laravel::abort(404));
                }

                match crate::http::sign_in_with_identity::<P>(
                    auth, &*users, session, request, &identity, remember,
                )
                .await?
                {
                    Ok(response) => Ok(response),
                    Err(refusal) => Err(crate::http::refused(&config.username, &refusal)),
                }
            }
            SignInWith::Factor(key) => {
                crate::http::sign_in_with_key::<P>(auth, &*users, session, request, &key).await
            }
        }
    })
}
