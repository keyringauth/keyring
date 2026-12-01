//! Checks an application runs against its own setup, as the PHP package's
//! `KeyringConformance`.

use std::future::Future;
use std::pin::Pin;
use std::time::{Duration, Instant};

use laravel::Application;
use laravel::auth::{Authenticatable, UserProvider};
use laravel::db;
use laravel::testing::prelude::*;
use laravel::testing::{TestRequest, TestResponse};
use serde_json::{Map, Value, json};

use super::acting::{InteractsWithKeyring, Proofs, SessionErrors};
use crate::api::Assurance;
use crate::config::KeyringConfig;
use crate::events::RegisteredSessionEnded;
use crate::login::Factor;
use crate::user::IntegerId;

/// One of the checks [`KeyringConformance`] runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Check {
    /// A correct password signs the user in or leads to the challenge page.
    SignsInWithAPasswordOrAsksForMore,
    /// A wrong password and an unknown account get the same error.
    GivesTheSameErrorForWrongPasswordsAndUnknownAccounts,
    /// Registering with a taken address is answered the same as a free one,
    /// and signs nobody in. Skipped while registration is off, or with
    /// `registration.reveal_taken`.
    RegistersATakenAddressLikeAFreeOne,
    /// The application's own saves refuse to change protected attributes
    /// outside Keyring's flows: its `UpdatesUserPasswords` action for the
    /// password, and its `ChangesEmails` action for the address. Skipped
    /// when nothing is protected.
    ProtectsEmailAndPassword,
    /// Changing sign-in methods needs a fresh verification.
    RequiresAFreshVerificationToChangeSignInMethods,
    /// Every enrollable factor can begin enrolling, except single sign-on,
    /// which needs a provider to send the user to.
    LetsEveryEnrollableFactorBeginEnrolling,
    /// Signing out revokes the registered session.
    RevokesTheSessionOnSignOut,
    /// Signing out announces the ended session once, with a
    /// [`RegisteredSessionEnded`].
    AnnouncesEachSessionThatEnds,
    /// `keyring_sessions` has the columns that record which ended sessions
    /// were announced, so `keyring:sweep` can run.
    CanNoteWhichEndedSessionsWereAnnounced,
    /// `keyring_sessions` keeps the `origin` a session started on when the
    /// session moves, so its handle holds.
    KeepsASessionsHandleWhenItMoves,
    /// Every route that starts a session runs Keyring's session middleware,
    /// [`AuthenticateSession`](crate::http::AuthenticateSession).
    ChecksTheSessionOnEverySignedInRoute,
    /// Passwords of 64 characters are allowed: `passwords.max` is at least
    /// 64.
    TakesPasswordsOf64Characters,
    /// Password resets have a `throttle`, so one account can't be sent a
    /// reset link as often as anyone asks. Skipped while resets are off.
    LimitsHowOftenAnAccountIsSentAResetLink,
    /// One password hash takes less time than `timebox`, so a refusal that
    /// hashes doesn't take longer than one that doesn't.
    HoldsARefusalForLongerThanAPasswordHashTakes,
}

impl Check {
    /// Every check, in the order they run.
    pub const ALL: [Self; 14] = [
        Self::SignsInWithAPasswordOrAsksForMore,
        Self::GivesTheSameErrorForWrongPasswordsAndUnknownAccounts,
        Self::RegistersATakenAddressLikeAFreeOne,
        Self::ProtectsEmailAndPassword,
        Self::RequiresAFreshVerificationToChangeSignInMethods,
        Self::LetsEveryEnrollableFactorBeginEnrolling,
        Self::RevokesTheSessionOnSignOut,
        Self::AnnouncesEachSessionThatEnds,
        Self::CanNoteWhichEndedSessionsWereAnnounced,
        Self::KeepsASessionsHandleWhenItMoves,
        Self::ChecksTheSessionOnEverySignedInRoute,
        Self::TakesPasswordsOf64Characters,
        Self::LimitsHowOftenAnAccountIsSentAResetLink,
        Self::HoldsARefusalForLongerThanAPasswordHashTakes,
    ];

    /// Its name, as the PHP package's test method names it, without
    /// `test_keyring_`.
    pub fn name(self) -> &'static str {
        match self {
            Self::SignsInWithAPasswordOrAsksForMore => "signs_in_with_a_password_or_asks_for_more",
            Self::GivesTheSameErrorForWrongPasswordsAndUnknownAccounts => {
                "gives_the_same_error_for_wrong_passwords_and_unknown_accounts"
            }
            Self::RegistersATakenAddressLikeAFreeOne => "registers_a_taken_address_like_a_free_one",
            Self::ProtectsEmailAndPassword => "protects_email_and_password",
            Self::RequiresAFreshVerificationToChangeSignInMethods => {
                "requires_a_fresh_verification_to_change_sign_in_methods"
            }
            Self::LetsEveryEnrollableFactorBeginEnrolling => {
                "lets_every_enrollable_factor_begin_enrolling"
            }
            Self::RevokesTheSessionOnSignOut => "revokes_the_session_on_sign_out",
            Self::AnnouncesEachSessionThatEnds => "announces_each_session_that_ends",
            Self::CanNoteWhichEndedSessionsWereAnnounced => {
                "can_note_which_ended_sessions_were_announced"
            }
            Self::KeepsASessionsHandleWhenItMoves => "keeps_a_sessions_handle_when_it_moves",
            Self::ChecksTheSessionOnEverySignedInRoute => {
                "checks_the_session_on_every_signed_in_route"
            }
            Self::TakesPasswordsOf64Characters => "takes_passwords_of_64_characters",
            Self::LimitsHowOftenAnAccountIsSentAResetLink => {
                "limits_how_often_an_account_is_sent_a_reset_link"
            }
            Self::HoldsARefusalForLongerThanAPasswordHashTakes => {
                "holds_a_refusal_for_longer_than_a_password_hash_takes"
            }
        }
    }
}

/// How a check went.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Passed,
    /// What's wrong, and what to do about it.
    Failed(String),
    /// Why it doesn't apply: the setup doesn't use what it checks. A skip
    /// isn't a pass.
    Skipped(String),
}

/// How each check went.
#[derive(Debug, Clone, Default)]
pub struct ConformanceReport {
    pub outcomes: Vec<(Check, Outcome)>,
}

impl ConformanceReport {
    /// The checks that failed, with what's wrong.
    pub fn failures(&self) -> Vec<(Check, &str)> {
        self.outcomes
            .iter()
            .filter_map(|(check, outcome)| match outcome {
                Outcome::Failed(message) => Some((*check, message.as_str())),
                _ => None,
            })
            .collect()
    }

    /// The checks that were skipped, with why.
    pub fn skipped(&self) -> Vec<(Check, &str)> {
        self.outcomes
            .iter()
            .filter_map(|(check, outcome)| match outcome {
                Outcome::Skipped(reason) => Some((*check, reason.as_str())),
                _ => None,
            })
            .collect()
    }

    /// How the check went, if it ran.
    pub fn outcome(&self, check: Check) -> Option<&Outcome> {
        self.outcomes
            .iter()
            .find(|(ran, _)| *ran == check)
            .map(|(_, outcome)| outcome)
    }

    /// Assert no check failed. Skipped checks are printed with why, since
    /// a skip isn't a pass.
    ///
    /// # Panics
    ///
    /// When one failed, listing every failure.
    #[track_caller]
    pub fn assert_passed(&self) -> &Self {
        for (check, reason) in self.skipped() {
            eprintln!("Keyring conformance: {} skipped: {reason}", check.name());
        }

        let failures = self.failures();
        assert!(
            failures.is_empty(),
            "Keyring's guarantees don't hold for this setup:\n\n{}",
            failures
                .iter()
                .map(|(check, message)| format!("- {}: {message}", check.name()))
                .collect::<Vec<_>>()
                .join("\n")
        );

        self
    }
}

type Users<U> = Box<dyn Fn() -> Pin<Box<dyn Future<Output = laravel::Result<U>>>>>;
type Username<U> = Box<dyn Fn(&U) -> String>;

/// Checks that an application's setup still keeps Keyring's guarantees, as
/// the PHP package's `KeyringConformance` trait: its policy, factors,
/// actions and routes. A check for a feature that's off is skipped, with
/// the reason. Run them from a test of the application's own:
///
/// ```no_run
/// # #[derive(Clone)] struct User { email: String }
/// # impl laravel::auth::Authenticatable for User {
/// #     type Id = i64;
/// #     fn auth_id(&self) -> i64 { 1 }
/// #     fn auth_password(&self) -> Option<&laravel::hash::PasswordHash> { None }
/// #     fn remember_token(&self) -> Option<&str> { None }
/// # }
/// # struct Users;
/// # impl laravel::auth::UserProvider for Users {
/// #     type User = User;
/// #     async fn find(&self, _: &i64) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn find_for_login(&self, _: &str) -> laravel::Result<Option<User>> { Ok(None) }
/// #     async fn update_password(&self, _: &User, _: &laravel::hash::PasswordHash) -> laravel::Result<()> { Ok(()) }
/// #     async fn update_remember_token(&self, _: &User, _: &str) -> laravel::Result<()> { Ok(()) }
/// # }
/// # async fn make_user() -> laravel::Result<User> { todo!() }
/// use laravel_keyring::testing::KeyringConformance;
///
/// # async fn test(app: laravel::Application) {
/// KeyringConformance::<Users>::new(make_user, |user: &User| user.email.clone())
///     .run(&app)
///     .await
///     .assert_passed();
/// # }
/// ```
///
/// `user` makes a new user each time it's called, whose password is
/// `password` (or [`password`](Self::password)'s), whose email is
/// verified, and who has no extra factors; `username` gives what they sign
/// in with. Fake notifications in the test, so enrolling the email code
/// factor sends no real mail.
///
/// The checks share the test's database. To run each on a database of its
/// own, run them one by one with [`check`](Self::check) from tests of their
/// own.
///
/// The timing check times a hash on the test machine, so it's a guide to
/// the servers, not a measurement of them. Bcrypt is timed at 12 rounds,
/// or the application's own setting if that's higher, unless
/// [`production_hash_rounds`](Self::production_hash_rounds) says what
/// production uses.
///
/// Not ported from the PHP package's: the mandatory pipeline steps check
/// (here a change to one stops the application booting), the session
/// registry's (the registry is Keyring's own table, with no drivers of the
/// application's), and the bcrypt half of the password length check
/// (laravel-rust only hashes with bcrypt, which reads 72 bytes, so Keyring
/// refuses longer passwords and there's nothing to switch to).
pub struct KeyringConformance<P: UserProvider> {
    user: Users<P::User>,
    username: Username<P::User>,
    password: String,
    registration: Box<dyn Fn(&str) -> Value>,
    production_rounds: Option<u32>,
    unchecked_routes: Vec<String>,
}

impl<P> KeyringConformance<P>
where
    P: UserProvider,
    <P::User as Authenticatable>::Id: IntegerId,
{
    /// The checks, with how to make a user and read what they sign in with.
    pub fn new<F, Fut>(user: F, username: impl Fn(&P::User) -> String + 'static) -> Self
    where
        F: Fn() -> Fut + 'static,
        Fut: Future<Output = laravel::Result<P::User>> + 'static,
    {
        Self {
            user: Box::new(move || Box::pin(user())),
            username: Box::new(username),
            password: "password".to_owned(),
            registration: Box::new(|email| {
                json!({
                    "name": "Avery Quinn",
                    "email": email,
                    "password": "Xk4-mR9vTq2-Lw7bZp5-Hd3n",
                    "password_confirmation": "Xk4-mR9vTq2-Lw7bZp5-Hd3n",
                })
            }),
            production_rounds: None,
            unchecked_routes: Vec::new(),
        }
    }

    /// The password the users have, if not `password`.
    #[must_use]
    pub fn password(mut self, password: &str) -> Self {
        password.clone_into(&mut self.password);
        self
    }

    /// The form the application's `CreatesNewUsers` action accepts for an
    /// address, if it validates more than `name`, `email`, `password` and
    /// `password_confirmation`.
    #[must_use]
    pub fn registration(mut self, form: impl Fn(&str) -> Value + 'static) -> Self {
        self.registration = Box::new(form);
        self
    }

    /// The bcrypt rounds production hashes with, if they differ from the
    /// tests'.
    #[must_use]
    pub fn production_hash_rounds(mut self, rounds: u32) -> Self {
        self.production_rounds = Some(rounds);
        self
    }

    /// The URIs of routes left out of the session middleware check on
    /// purpose.
    #[must_use]
    pub fn acknowledge_unchecked_routes(mut self, uris: &[&str]) -> Self {
        self.unchecked_routes = uris.iter().map(|uri| (*uri).to_owned()).collect();
        self
    }

    /// Run every check, in order.
    pub async fn run(&self, app: &Application) -> ConformanceReport {
        let mut report = ConformanceReport::default();

        for check in Check::ALL {
            report.outcomes.push((check, self.check(app, check).await));
        }

        report
    }

    /// Run one check. A check that fails to run at all, as when the user
    /// can't be made, fails with the error.
    pub async fn check(&self, app: &Application, check: Check) -> Outcome {
        let ran = match check {
            Check::SignsInWithAPasswordOrAsksForMore => self.signs_in(app).await,
            Check::GivesTheSameErrorForWrongPasswordsAndUnknownAccounts => {
                self.same_error(app).await
            }
            Check::RegistersATakenAddressLikeAFreeOne => self.registers_alike(app).await,
            Check::ProtectsEmailAndPassword => self.protects().await,
            Check::RequiresAFreshVerificationToChangeSignInMethods => self.needs_fresh(app).await,
            Check::LetsEveryEnrollableFactorBeginEnrolling => self.begins_enrolling(app).await,
            Check::RevokesTheSessionOnSignOut => self.revokes_on_sign_out(app).await,
            Check::AnnouncesEachSessionThatEnds => self.announces(app).await,
            Check::CanNoteWhichEndedSessionsWereAnnounced => Ok(announcement_columns().await),
            Check::KeepsASessionsHandleWhenItMoves => Ok(origin_column().await),
            Check::ChecksTheSessionOnEverySignedInRoute => Ok(self.routes_checked(app).await),
            Check::TakesPasswordsOf64Characters => Ok(long_passwords()),
            Check::LimitsHowOftenAnAccountIsSentAResetLink => Ok(reset_throttle()),
            Check::HoldsARefusalForLongerThanAPasswordHashTakes => Ok(self.timebox().await),
        };

        ran.unwrap_or_else(|error| Outcome::Failed(format!("The check couldn't run: {error}")))
    }

    async fn signs_in(&self, app: &Application) -> laravel::Result<Outcome> {
        let user = (self.user)().await?;
        let username = (self.username)(&user);
        let answer = json(app.post("/login"))
            .json(json!({ (config().username): username, "password": self.password }))
            .await;
        let status = answer.status().as_u16();

        Ok(if status == 200 || status == 202 {
            Outcome::Passed
        } else {
            Outcome::Failed(format!(
                "A correct password should either sign in or lead to the challenge page, but \
                 POST /login answered {status}: {}",
                answer.text()
            ))
        })
    }

    async fn same_error(&self, app: &Application) -> laravel::Result<Outcome> {
        let user = (self.user)().await?;
        let field = config().username;
        let refused = async |username: String| {
            let answer = json(app.post("/login"))
                .json(json!({ (&field): username, "password": "definitely-wrong" }))
                .await;

            (
                SessionErrors::of(&answer).first(&field),
                signed_in(app, &answer).await,
            )
        };

        let (wrong, wrong_signed_in) = refused((self.username)(&user)).await;
        let (unknown, unknown_signed_in) =
            refused(format!("nobody-{}@example.com", laravel::str::random(12))).await;

        Ok(if wrong.is_empty() {
            Outcome::Failed(format!(
                "A wrong password should be refused with an error on `{field}`."
            ))
        } else if wrong != unknown {
            Outcome::Failed(format!(
                "Login errors must not reveal which accounts exist: a wrong password got \
                 {wrong:?}, an unknown account {unknown:?}."
            ))
        } else if wrong_signed_in || unknown_signed_in {
            Outcome::Failed("A refused sign in signed someone in.".to_owned())
        } else {
            Outcome::Passed
        })
    }

    async fn registers_alike(&self, app: &Application) -> laravel::Result<Outcome> {
        if !config().hides_registered_addresses() {
            return Ok(Outcome::Skipped(
                "Registration is off, or registration.reveal_taken lets it say when an address \
                 is taken."
                    .to_owned(),
            ));
        }

        let user = (self.user)().await?;
        let taken = crate::actions::of::<P::User>()
            .await?
            .address(&user)
            .unwrap_or_else(|| (self.username)(&user));
        let free = format!("nobody-{}@example.com", laravel::str::random(12));
        let mut answers = Vec::new();

        for address in [&taken, &free] {
            let answer = json(app.post("/register"))
                .json((self.registration)(address))
                .await;
            answers.push((
                answer.status().as_u16(),
                answer.json(),
                SessionErrors::of(&answer).to_map(),
                signed_in(app, &answer).await,
            ));
        }

        let (taken, free) = (&answers[0], &answers[1]);

        Ok(if !free.2.is_empty() {
            Outcome::Failed(format!(
                "Your CreatesNewUsers action refused the form: {}. Give one it accepts with \
                 `registration()`.",
                Value::Object(free.2.clone())
            ))
        } else if taken != free {
            Outcome::Failed(
                "Registration must answer the same for an address that has an account. Don't \
                 check in your CreatesNewUsers action whether it's taken: Keyring does."
                    .to_owned(),
            )
        } else if free.3 {
            Outcome::Failed(
                "Registering must not sign a new user in, or a taken address would show."
                    .to_owned(),
            )
        } else {
            Outcome::Passed
        })
    }

    async fn protects(&self) -> laravel::Result<Outcome> {
        let config = config();
        let protected = crate::protection::attributes();

        if protected.is_empty() {
            return Ok(Outcome::Skipped(
                "Nothing is protected: features.update_passwords protects the password, and \
                 features.email_changes the email."
                    .to_owned(),
            ));
        }

        let user = (self.user)().await?;
        let actions = crate::actions::of::<P::User>().await?;
        let mut problems = Vec::new();
        let refused = |result: laravel::Result<()>, attribute: &str| match result {
            Ok(()) => Some(format!(
                "The [{attribute}] attribute changed outside a Keyring flow: call \
                 `laravel_keyring::protection::guard()` where you save it."
            )),
            Err(error) if is_protected(&error) => None,
            Err(error) => Some(format!(
                "Saving [{attribute}] outside a Keyring flow failed, but not because it's \
                 protected: {error}"
            )),
        };

        if protected.iter().any(|attribute| attribute == "password") {
            let password = "something-new-and-long-enough";
            let input: Map<String, Value> = json!({
                "current_password": self.password,
                "password": password,
                "password_confirmation": password,
            })
            .as_object()
            .cloned()
            .unwrap_or_default();

            problems.extend(refused(actions.update(&user, input).await, "password"));
        }

        if protected.contains(&config.email) {
            let email = format!("changed-{}@example.com", laravel::str::random(12));

            problems.extend(refused(
                actions.save_email(&user, &email, false).await,
                &config.email,
            ));
        }

        Ok(if problems.is_empty() {
            Outcome::Passed
        } else {
            Outcome::Failed(problems.join(" "))
        })
    }

    async fn needs_fresh(&self, app: &Application) -> laravel::Result<Outcome> {
        let Some(factor) = enrollable().into_iter().next() else {
            return Ok(no_enrollable());
        };

        let user = (self.user)().await?;
        let a_day_ago =
            laravel::time::Timestamp::from_second(crate::login::unix_now() - 24 * 60 * 60)
                .map_err(|error| laravel::Error::msg(error.to_string()))?;
        let answer = json(app.post(format!("/user/authenticators/{factor}")))
            .acting_as(&user)
            .with_proofs(Proofs::level(Assurance::Aal1).fresh_at(a_day_ago))
            .json(json!({}))
            .await;
        let status = answer.status().as_u16();

        Ok(if status == 423 {
            Outcome::Passed
        } else {
            Outcome::Failed(format!(
                "Adding a sign-in method without a recent verification should ask for one \
                 (423), but POST /user/authenticators/{factor} answered {status}."
            ))
        })
    }

    async fn begins_enrolling(&self, app: &Application) -> laravel::Result<Outcome> {
        let factors = enrollable();

        if factors.is_empty() {
            return Ok(no_enrollable());
        }

        let user = (self.user)().await?;
        let mut problems = Vec::new();

        // Its first second factor takes the password, typed again.
        for factor in factors {
            let answer = json(app.post(format!("/user/authenticators/{factor}")))
                .acting_as(&user)
                .with_assurance(Assurance::Aal1)
                .json(json!({ "password": self.password }))
                .await;
            let status = answer.status().as_u16();

            // Linking an identity provider begins by asking it where to
            // send the user, which needs one standing in for it. Without a
            // provider named, it asks which.
            let began = if factor == Factor::Sso.key() {
                status == 422 && !SessionErrors::of(&answer).get("provider").is_empty()
            } else {
                status == 200
            };

            if !began {
                problems.push(format!("{factor} answered {status}: {}", answer.text()));
            }
        }

        Ok(if problems.is_empty() {
            Outcome::Passed
        } else {
            Outcome::Failed(format!(
                "Every sign-in method should begin enrolling: {}",
                problems.join("; ")
            ))
        })
    }

    /// Sign the user in with a registered session, then sign out: the
    /// record, and the response that signed out.
    async fn sign_in_and_out(
        &self,
        app: &Application,
    ) -> laravel::Result<Result<(crate::sessions::Record, TestResponse), Outcome>> {
        let user = (self.user)().await?;
        // Any request registers the session; a signed-in user is sent home
        // from the login page.
        let first = app
            .get("/login")
            .acting_as(&user)
            .with_assurance(Assurance::Aal1)
            .await;
        let Some(id) = first
            .session(crate::sessions::KEY)
            .and_then(Value::as_str)
            .map(str::to_owned)
        else {
            return Ok(Err(Outcome::Failed(
                "Signed-in sessions should be registered: is Keyring's session middleware \
                 (AuthenticateSession) on the web group?"
                    .to_owned(),
            )));
        };

        let signed_out = json(app.post("/logout"))
            .acting_as(&user)
            .with_cookies_from(&first)
            .await;
        let record = crate::sessions::find(&id)
            .await?
            .ok_or_else(|| laravel::Error::msg("the session's record is gone"))?;

        Ok(Ok((record, signed_out)))
    }

    async fn revokes_on_sign_out(&self, app: &Application) -> laravel::Result<Outcome> {
        let (record, _) = match self.sign_in_and_out(app).await? {
            Ok(signed_out) => signed_out,
            Err(outcome) => return Ok(outcome),
        };

        Ok(if record.revoked_at.is_some() {
            Outcome::Passed
        } else {
            Outcome::Failed("Signing out should revoke the registered session.".to_owned())
        })
    }

    async fn announces(&self, app: &Application) -> laravel::Result<Outcome> {
        let events = laravel::event::fake().only::<RegisteredSessionEnded>();
        let (record, _) = match self.sign_in_and_out(app).await? {
            Ok(signed_out) => signed_out,
            Err(outcome) => return Ok(outcome),
        };
        let announced = events.dispatched::<RegisteredSessionEnded>();
        let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
        let handle = crate::sessions::handles(&encrypter, record.origin())
            .into_iter()
            .next()
            .unwrap_or_default();

        Ok(match announced.as_slice() {
            [ended] if ended.handle != handle => Outcome::Failed(
                "The session that ended should be announced by the handle it had.".to_owned(),
            ),
            [ended] if ended.reason != "logged_out" => Outcome::Failed(format!(
                "Signing out should be announced as logged_out, not {}.",
                ended.reason
            )),
            [_] => Outcome::Passed,
            _ => Outcome::Failed(format!(
                "Signing out should announce the session that ended, once, and it was \
                 announced {} times. Nothing is announced while a transaction the test opened \
                 itself is still open: the announcement waits for it to commit.",
                announced.len()
            )),
        })
    }

    async fn routes_checked(&self, app: &Application) -> Outcome {
        let mut unchecked: Vec<String> = app
            .routes()
            .iter()
            .filter(|route| {
                let has = |name: &str| route.middleware.iter().any(|held| held.contains(name));

                (has("StartSession") || has("auth::middleware::Authenticate"))
                    && !has("laravel_keyring::http::session::AuthenticateSession")
            })
            .map(|route| route.uri.clone())
            .filter(|uri| !self.unchecked_routes.contains(uri))
            .collect();
        unchecked.dedup();

        if unchecked.is_empty() {
            Outcome::Passed
        } else {
            Outcome::Failed(format!(
                "These routes start a session without Keyring's session middleware, so a \
                 session that was revoked or timed out keeps working on them: {}. Keep them in \
                 the web group, where KeyringServiceProvider adds AuthenticateSession, or list \
                 them with `acknowledge_unchecked_routes()`.",
                unchecked.join(", ")
            ))
        }
    }

    async fn timebox(&self) -> Outcome {
        let timebox = config().timebox;
        let rounds = self
            .production_rounds
            .unwrap_or_else(|| laravel::config().hashing.rounds.max(12));

        let mut took = Duration::MAX;
        for _ in 0..3 {
            let password = laravel::str::random(32);
            let started = Instant::now();
            let _ = tokio::task::spawn_blocking(move || bcrypt::hash(password, rounds)).await;
            took = took.min(started.elapsed());
        }

        if took < timebox {
            Outcome::Passed
        } else {
            Outcome::Failed(format!(
                "One password hash took {}ms here and timebox is {}ms, so a refusal that hashes \
                 takes longer than one that doesn't, and shows which accounts exist. Set \
                 KeyringConfig::timebox comfortably above what a hash takes on your servers, or \
                 give the rounds production hashes with to `production_hash_rounds()`.",
                took.as_millis(),
                timebox.as_millis()
            ))
        }
    }
}

/// The request, asking for JSON.
fn json(request: TestRequest) -> TestRequest {
    request.header("accept", "application/json")
}

fn config() -> KeyringConfig {
    laravel::config().section::<KeyringConfig>().clone()
}

/// Whether the browser that got this answer is signed in, asked as a
/// frontend would.
async fn signed_in(app: &Application, answer: &TestResponse) -> bool {
    json(app.get("/user/sessions"))
        .with_cookies_from(answer)
        .await
        .status()
        .is_success()
}

fn is_protected(error: &laravel::Error) -> bool {
    error
        .downcast_ref::<crate::protection::ProtectedAttribute>()
        .is_some()
        || error.chain().any(|cause| {
            cause
                .downcast_ref::<crate::protection::ProtectedAttribute>()
                .is_some()
        })
}

/// The factors users can add themselves, when they're allowed to.
fn enrollable() -> Vec<String> {
    let config = config();

    if !config.features.manage_authenticators {
        return Vec::new();
    }

    crate::registered_factors()
        .into_iter()
        .filter(|key| crate::enrollment::enrollable(&Factor::from_key(key), &config))
        .collect()
}

fn no_enrollable() -> Outcome {
    Outcome::Skipped(
        "No sign-in methods to set up: register some, and turn on \
         features.manage_authenticators."
            .to_owned(),
    )
}

async fn announcement_columns() -> Outcome {
    let found = db::query!(
        "SELECT announced_at, end_reason, announce_attempts, announce_after
        FROM keyring_sessions WHERE 1 = 0"
    )
    .select()
    .await;

    match found {
        Ok(_) => Outcome::Passed,
        Err(_) => Outcome::Failed(
            "keyring_sessions is missing the columns that note which ended sessions were \
             announced (announced_at, end_reason, announce_attempts, announce_after). Run \
             Keyring's migrations."
                .to_owned(),
        ),
    }
}

async fn origin_column() -> Outcome {
    let found = db::query!("SELECT origin FROM keyring_sessions WHERE 1 = 0")
        .select()
        .await;

    match found {
        Ok(_) => Outcome::Passed,
        Err(_) => Outcome::Failed(
            "keyring_sessions has no origin column, so a session that moves to a new record \
             loses its handle. Run Keyring's migrations."
                .to_owned(),
        ),
    }
}

fn long_passwords() -> Outcome {
    let max = config().passwords.max;

    if max >= 64 {
        Outcome::Passed
    } else {
        Outcome::Failed(format!(
            "KeyringConfig::passwords.max is {max}: it should allow passwords of at least 64 \
             characters."
        ))
    }
}

fn reset_throttle() -> Outcome {
    let config = config();

    if !config.features.reset_passwords {
        return Outcome::Skipped(
            "Password resets are off: turn on features.reset_passwords.".to_owned(),
        );
    }

    if config.passwords.throttle.is_zero() {
        Outcome::Failed(
            "KeyringConfig::passwords.throttle is zero, so one account can be sent a reset link \
             as often as anyone asks, from as many addresses as they have. Set it to how long an \
             account waits between links: a minute is what a new Laravel app has."
                .to_owned(),
        )
    } else {
        Outcome::Passed
    }
}
