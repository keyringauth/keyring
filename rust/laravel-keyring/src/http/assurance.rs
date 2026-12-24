//! An application's own routes can ask for an assurance level, as the PHP
//! package's `keyring:aal2` middleware asks it.

use std::marker::PhantomData;

use laravel::auth::{Authenticatable, Authenticated, UserProvider};
use laravel::axum::extract::FromRequestParts;
use laravel::http::{Middleware, Next, Request, Response};
use laravel::session::Session;

use super::config;
use super::session::auth_of;
use crate::login::Requirement;
use crate::step_up;
use crate::user::IntegerId;

/// Lets a request through once the session has reached an assurance level,
/// as the PHP package's `RequireAssurance` (`keyring:aal2`): AAL2 unless
/// [`aal1`](Self::aal1) or [`aal3`](Self::aal3) says otherwise. What the
/// session proved counts toward each level on that level's own clock, so a
/// level lapses (`sessions.levels`), and the next route that asks for it
/// asks again. More can be asked of the level, as `keyring:aal2,device-bound`
/// asks it: [`device_bound`](Self::device_bound) wants a key that can't
/// leave its device among what was proved, attested or not, and
/// [`phishing_resistant`](Self::phishing_resistant) any passkey or
/// security key. An emailed code counts for nothing here.
///
/// A session short of it begins a confirm and is answered as
/// [`RequireFreshVerification`](super::RequireFreshVerification) answers:
/// a `423` `{ "message", "page": "confirm", "redirect" }` for JSON, and a
/// redirect to the confirm page otherwise. The confirm builds on what still
/// counts toward the level, as the PHP package's `unlessReached()` does. A user
/// without the authenticators for it gets the `403` `enroll-first`, a browser
/// impersonating the user the `403` `impersonating`, and a guest Laravel for
/// Rust's `401` (a browser is sent to the login page), as the PHP package
/// throws `AuthenticationException`.
///
/// It goes in the `web` group, after the session has started: without the
/// session it fails closed, as a server error.
///
/// ```no_run
/// # struct Users;
/// # #[derive(Clone)] struct User;
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # impl laravel::auth::UserProvider for Users {
/// #     type User = User;
/// #     async fn find(&self, _: &i64) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn update_password(&self, _: &User, _: &laravel::hash::PasswordHash) -> laravel::Result<()> { Ok(()) }
/// #     async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> { Ok(()) }
/// # }
/// # async fn billing() {}
/// # async fn keys() {}
/// use laravel_keyring::http::RequireAssurance;
///
/// # fn routes(route: &mut laravel::routing::Router) {
/// // keyring:aal2
/// route.middleware(RequireAssurance::<Users>::aal2()).group(|route| {
///     route.get("/billing", billing);
/// });
///
/// // keyring:aal2,device-bound
/// route
///     .middleware(RequireAssurance::<Users>::aal2().device_bound())
///     .group(|route| {
///         route.get("/keys", keys);
///     });
/// # }
/// ```
pub struct RequireAssurance<P> {
    level: u8,
    requirement: Requirement,
    provider: PhantomData<fn() -> P>,
}

impl<P> RequireAssurance<P> {
    fn level(level: u8) -> Self {
        let requirement = Requirement::for_level(level);

        Self {
            level,
            // A recovery code stands in for a lost factor beside another
            // one, never as the whole of what's asked, as a fresh
            // verification of one factor never takes one either.
            requirement: if level < 2 {
                requirement.without_recovery_codes()
            } else {
                requirement
            },
            provider: PhantomData,
        }
    }

    /// AAL1, `keyring:aal1`: any one factor but a recovery code alone.
    pub fn aal1() -> Self {
        Self::level(1)
    }

    /// AAL2, `keyring:aal2` (or bare `keyring`): two kinds of factor, one of
    /// them something the user has.
    pub fn aal2() -> Self {
        Self::level(2)
    }

    /// AAL3, `keyring:aal3`: AAL2 with an attested key that can't leave its
    /// device. Without attestation no session reaches it, and users are sent
    /// to enroll.
    pub fn aal3() -> Self {
        Self::level(3)
    }

    /// A phishing-resistant key among what was proved, as
    /// `keyring:aal2,phishing-resistant`: any passkey or security key.
    #[must_use]
    pub fn phishing_resistant(self) -> Self {
        Self {
            requirement: self.requirement.phishing_resistant(),
            ..self
        }
    }

    /// A key that can't leave its device among what was proved, attested or
    /// not, as `keyring:aal2,device-bound`.
    #[must_use]
    pub fn device_bound(self) -> Self {
        Self {
            requirement: self.requirement.device_bound(),
            ..self
        }
    }
}

impl<P> Default for RequireAssurance<P> {
    fn default() -> Self {
        Self::aal2()
    }
}

impl<P> Clone for RequireAssurance<P> {
    fn clone(&self) -> Self {
        Self {
            level: self.level,
            requirement: self.requirement.clone(),
            provider: PhantomData,
        }
    }
}

impl<P> std::fmt::Debug for RequireAssurance<P> {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RequireAssurance")
            .field("level", &self.level)
            .field("requirement", &self.requirement)
            .finish()
    }
}

impl<P> Middleware for RequireAssurance<P>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    async fn handle(&self, request: Request, next: Next) -> laravel::Result<Response> {
        let config = config();

        // Without the session there's nothing to say what was proved, and
        // letting the request through would skip the check altogether.
        let Some(session) = request.extension::<Session>().cloned() else {
            return Err(laravel::Error::msg(
                "RequireAssurance needs the session: put it on a route in the web group",
            ));
        };

        let (request, auth) = auth_of::<P::User>(request).await?;
        // A guest is turned away as Laravel for Rust's `Authenticated` turns one
        // away, whose error only it can make. Never let through.
        let Some(user) = auth.user().await? else {
            let (mut parts, _) = request.into_http().into_parts();

            return Err(
                match <Authenticated<P::User> as FromRequestParts<()>>::from_request_parts(
                    &mut parts,
                    &(),
                )
                .await
                {
                    Err(error) => error,
                    Ok(_) => laravel::abort(401),
                },
            );
        };

        match step_up::unless_reached::<P>(
            &request,
            &session,
            &config,
            &user,
            self.level,
            self.requirement.clone(),
            false,
        )
        .await?
        {
            Some(response) => Ok(response),
            None => Ok(next.run(request).await),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::login::{Factor, Proof};

    struct Users;

    #[test]
    fn a_recovery_code_is_never_offered_alone_for_aal1() {
        let config = crate::config::KeyringConfig::default();
        let mut codes = crate::login::authenticators::Authenticator::password();
        codes.id = "codes".to_owned();
        codes.factor = Factor::Recovery;
        codes.secret = Some(r#"["hash"]"#.to_owned());
        let keyring = [
            crate::login::authenticators::Authenticator::password(),
            codes,
        ];

        let offered = RequireAssurance::<Users>::aal1().requirement.options(
            &[],
            &keyring,
            &config,
            crate::login::Purpose::Confirm,
        );
        assert_eq!(offered.len(), 1);
        assert_eq!(offered[0].factor, Factor::Password);
        assert!(
            RequireAssurance::<Users>::aal1()
                .requirement
                .is_met_by(&[Proof::new(Factor::Password)])
        );
    }

    #[test]
    fn beside_another_factor_a_recovery_code_counts_toward_aal2() {
        let proved = [Proof::new(Factor::Password), Proof::new(Factor::Recovery)];

        assert!(
            RequireAssurance::<Users>::aal2()
                .requirement
                .is_met_by(&proved)
        );
    }

    #[test]
    fn named_variants_ask_more_of_the_level() {
        let proved = [Proof::new(Factor::Password), Proof::new(Factor::Totp)];

        assert!(
            RequireAssurance::<Users>::aal2()
                .requirement
                .is_met_by(&proved)
        );
        assert!(
            !RequireAssurance::<Users>::aal2()
                .device_bound()
                .requirement
                .is_met_by(&proved)
        );
        assert!(
            !RequireAssurance::<Users>::aal2()
                .phishing_resistant()
                .requirement
                .is_met_by(&proved)
        );
    }
}
