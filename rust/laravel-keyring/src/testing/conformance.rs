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
use crate::registry::{self, Registry};
use crate::user::IntegerId;

/// One of the checks [`KeyringConformance`] runs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Check {
    /// A correct password signs the user in or leads to the challenge page.
    SignsInWithAPasswordOrAsksForMore,
    /// No mandatory pipeline step was dangerously removed or replaced
    /// ([`dangerously_changed_steps`](crate::pipeline::dangerously_changed_steps))
    /// that the application hasn't acknowledged with
    /// [`acknowledge_dangerous_steps`](KeyringConformance::acknowledge_dangerous_steps).
    KeepsItsMandatoryPipelineSteps,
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
    /// Ending other sessions needs a recent owner verification.
    RequiresARecentVerificationToEndOtherSessions,
    /// Every enrollable factor can begin enrolling, except single sign-on,
    /// which needs a provider to send the user to.
    LetsEveryEnrollableFactorBeginEnrolling,
    /// Signing out revokes the registered session.
    RevokesTheSessionOnSignOut,
    /// Signing out announces the ended session once, with a
    /// [`RegisteredSessionEnded`].
    AnnouncesEachSessionThatEnds,
    /// The database registry's table has the columns that record which
    /// ended sessions were announced, so `keyring:sweep` can run. Skipped
    /// for any other registry driver, which keeps no such note.
    CanNoteWhichEndedSessionsWereAnnounced,
    /// The session registry keeps the `origin` a session started on when the
    /// session moves to a new record, so its handle holds and finds it.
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
    pub const ALL: [Self; 16] = [
        Self::SignsInWithAPasswordOrAsksForMore,
        Self::KeepsItsMandatoryPipelineSteps,
        Self::GivesTheSameErrorForWrongPasswordsAndUnknownAccounts,
        Self::RegistersATakenAddressLikeAFreeOne,
        Self::ProtectsEmailAndPassword,
        Self::RequiresAFreshVerificationToChangeSignInMethods,
        Self::RequiresARecentVerificationToEndOtherSessions,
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
            Self::KeepsItsMandatoryPipelineSteps => "keeps_its_mandatory_pipeline_steps",
            Self::GivesTheSameErrorForWrongPasswordsAndUnknownAccounts => {
                "gives_the_same_error_for_wrong_passwords_and_unknown_accounts"
            }
            Self::RegistersATakenAddressLikeAFreeOne => "registers_a_taken_address_like_a_free_one",
            Self::ProtectsEmailAndPassword => "protects_email_and_password",
            Self::RequiresAFreshVerificationToChangeSignInMethods => {
                "requires_a_fresh_verification_to_change_sign_in_methods"
            }
            Self::RequiresARecentVerificationToEndOtherSessions => {
                "requires_a_recent_verification_to_end_other_sessions"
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
#[non_exhaustive]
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
/// Requests go to Keyring's routes where `prefix` and `domain` put them,
/// and the session checks work through the configured registry, whichever
/// driver, table and connection it's on.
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
/// A mandatory pipeline step the application dangerously removed or
/// replaced fails [`Check::KeepsItsMandatoryPipelineSteps`] until it's
/// listed with [`acknowledge_dangerous_steps`](Self::acknowledge_dangerous_steps),
/// as the PHP package's `keyringAcknowledgedDangerousSteps()`.
///
/// Not ported from the PHP package's: the check that a registry returns
/// the sessions it revokes, and the bcrypt half of the password length
/// check (Laravel for Rust only hashes with bcrypt, which reads 72 bytes, so
/// Keyring refuses longer passwords and there's nothing to switch to).
pub struct KeyringConformance<P: UserProvider> {
    user: Users<P::User>,
    username: Username<P::User>,
    password: String,
    registration: Box<dyn Fn(&str) -> Value>,
    production_rounds: Option<u32>,
    unchecked_routes: Vec<String>,
    dangerous_steps: Vec<String>,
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
            dangerous_steps: Vec::new(),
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

    /// The mandatory pipeline steps the application dangerously removes or
    /// replaces on purpose, by name as
    /// [`dangerously_changed_steps`](crate::pipeline::dangerously_changed_steps)
    /// lists them ([`ENSURE_NOT_RISK_LOCKED`](crate::pipeline::ENSURE_NOT_RISK_LOCKED),
    /// say), as the PHP package's `keyringAcknowledgedDangerousSteps()`.
    #[must_use]
    pub fn acknowledge_dangerous_steps(mut self, steps: &[&str]) -> Self {
        self.dangerous_steps = steps.iter().map(|step| (*step).to_owned()).collect();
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
            Check::KeepsItsMandatoryPipelineSteps => Ok(self.mandatory_steps()),
            Check::GivesTheSameErrorForWrongPasswordsAndUnknownAccounts => {
                self.same_error(app).await
            }
            Check::RegistersATakenAddressLikeAFreeOne => self.registers_alike(app).await,
            Check::ProtectsEmailAndPassword => self.protects().await,
            Check::RequiresAFreshVerificationToChangeSignInMethods => self.needs_fresh(app).await,
            Check::RequiresARecentVerificationToEndOtherSessions => {
                self.needs_recent_to_end_sessions(app).await
            }
            Check::LetsEveryEnrollableFactorBeginEnrolling => self.begins_enrolling(app).await,
            Check::RevokesTheSessionOnSignOut => self.revokes_on_sign_out(app).await,
            Check::AnnouncesEachSessionThatEnds => self.announces(app).await,
            Check::CanNoteWhichEndedSessionsWereAnnounced => announcement_columns().await,
            Check::KeepsASessionsHandleWhenItMoves => self.keeps_handle(app).await,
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
        let answer = json(keyring(app.post(path("/login"))))
            .json(json!({ (config().username): username, "password": self.password }))
            .await;
        let status = answer.status().as_u16();

        Ok(if status == 200 || status == 202 {
            Outcome::Passed
        } else {
            Outcome::Failed(format!(
                "A correct password should either sign in or lead to the challenge page, but \
                 POST {} answered {status}: {}",
                path("/login"),
                answer.text()
            ))
        })
    }

    async fn same_error(&self, app: &Application) -> laravel::Result<Outcome> {
        let user = (self.user)().await?;
        let field = config().username;
        let refused = async |username: String| {
            let answer = json(keyring(app.post(path("/login"))))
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
            let answer = json(keyring(app.post(path("/register"))))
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
        let enroll = path(&format!("/user/authenticators/{factor}"));
        let answer = json(keyring(app.post(&enroll)))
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
                 (423), but POST {enroll} answered {status}."
            ))
        })
    }

    async fn needs_recent_to_end_sessions(&self, app: &Application) -> laravel::Result<Outcome> {
        let user = (self.user)().await?;
        let a_day_ago =
            laravel::time::Timestamp::from_second(crate::login::unix_now() - 24 * 60 * 60)
                .map_err(|error| laravel::Error::msg(error.to_string()))?;
        let sessions = path("/user/sessions");
        let answer = json(keyring(app.delete(&sessions)))
            .acting_as(&user)
            .with_proofs(Proofs::level(Assurance::Aal1).fresh_at(a_day_ago))
            .await;
        let status = answer.status().as_u16();

        Ok(if status == 423 {
            Outcome::Passed
        } else {
            Outcome::Failed(format!(
                "Ending other sessions without a recent verification should ask for one (423), \
                 but DELETE {sessions} answered {status}."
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
            let answer = json(keyring(
                app.post(path(&format!("/user/authenticators/{factor}"))),
            ))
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
        let (user, first, id) = match self.sign_in(app).await? {
            Ok(signed_in) => signed_in,
            Err(outcome) => return Ok(Err(outcome)),
        };

        let signed_out = json(keyring(app.post(path("/logout"))))
            .acting_as(&user)
            .with_cookies_from(&first)
            .await;
        let record = crate::sessions::find(&id)
            .await?
            .ok_or_else(|| laravel::Error::msg("the session's record is gone"))?;

        Ok(Ok((record, signed_out)))
    }

    /// Sign a new user in with a registered session: the user, the
    /// response, and the ID of the session's record.
    async fn sign_in(
        &self,
        app: &Application,
    ) -> laravel::Result<Result<(P::User, TestResponse, String), Outcome>> {
        let user = (self.user)().await?;
        // Any request registers the session; a signed-in user is sent home
        // from the login page.
        let first = keyring(app.get(path("/login")))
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

        Ok(Ok((user, first, id)))
    }

    fn mandatory_steps(&self) -> Outcome {
        let mut unacknowledged = crate::pipeline::dangerously_changed_steps();
        unacknowledged.retain(|step| !self.dangerous_steps.contains(step));
        unacknowledged.dedup();

        if unacknowledged.is_empty() {
            Outcome::Passed
        } else {
            Outcome::Failed(format!(
                "Mandatory pipeline steps were removed or replaced: {}. If you meant to, list \
                 them with `acknowledge_dangerous_steps()`.",
                unacknowledged.join(", ")
            ))
        }
    }

    /// Move a signed-in session to a new record, as "remember me" and a
    /// step-up do, through the configured registry, and look it up by the
    /// handle it had, as the sessions list does.
    async fn keeps_handle(&self, app: &Application) -> laravel::Result<Outcome> {
        const HINT: &str = "The session registry should keep the record a session started on \
             (origin), so the session keeps its handle when it moves. On the database driver, \
             run Keyring's migrations. A driver of your own should store origin and return it.";

        let (user, _, id) = match self.sign_in(app).await? {
            Ok(signed_in) => signed_in,
            Err(outcome) => return Ok(outcome),
        };
        let config = config();
        let account = crate::account::Account::of(&user, &config)?;
        let now = crate::login::unix_now();
        let Some(first) = crate::sessions::find(&id).await? else {
            return Ok(Outcome::Failed(
                "Signed-in sessions should be registered: the session's record is gone.".to_owned(),
            ));
        };
        let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
        let handle = crate::sessions::handles(&encrypter, first.origin())
            .into_iter()
            .next()
            .unwrap_or_default();

        let moved = match crate::sessions::move_for_check(&account, &id, now).await {
            Ok(Some(moved)) => moved,
            Ok(None) => {
                return Ok(Outcome::Failed(format!(
                    "{HINT} Moving a session found it ended already."
                )));
            }
            Err(error) => {
                return Ok(Outcome::Failed(format!(
                    "{HINT} Moving a session failed: {error}"
                )));
            }
        };

        let origin = crate::sessions::find(&moved)
            .await?
            .map(|record| record.origin().to_owned());
        if origin.as_deref() != Some(first.origin()) {
            return Ok(Outcome::Failed(HINT.to_owned()));
        }

        let found = crate::sessions::find_by_handle(
            &account,
            &handle,
            &encrypter,
            now,
            crate::sessions::Idle::of(&config),
        )
        .await?;

        Ok(if found.is_some_and(|record| record.id == moved) {
            Outcome::Passed
        } else {
            Outcome::Failed(format!(
                "{HINT} Looking the session up among the user's own (for_user()) should find \
                 it too."
            ))
        })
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
            let hashed = tokio::task::spawn_blocking(move || bcrypt::hash(password, rounds)).await;
            let elapsed = started.elapsed();

            match hashed {
                Ok(Ok(_)) => took = took.min(elapsed),
                Ok(Err(error)) => {
                    return Outcome::Failed(format!(
                        "A password couldn't be hashed at {rounds} rounds, so how long one takes \
                         is unknown: {error}. Give the rounds production hashes with to \
                         `production_hash_rounds()`."
                    ));
                }
                Err(error) => {
                    return Outcome::Failed(format!("Hashing a password failed: {error}"));
                }
            }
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

/// The path of one of Keyring's routes, under `prefix`.
fn path(path: &str) -> String {
    crate::urls::path(path)
}

/// The request, sent to the host Keyring's routes answer on when `domain`
/// puts them on one.
fn keyring(request: TestRequest) -> TestRequest {
    match crate::urls::host(&config()) {
        Some(host) => request.header("host", host),
        None => request,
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
    json(keyring(app.get(path("/user/sessions"))))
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

/// Whether the database registry's table has the columns the sweep notes
/// announcements in, on its own connection and table. Skipped for any
/// other driver, as the PHP package's `sweeper()` is only the database
/// driver's.
async fn announcement_columns() -> laravel::Result<Outcome> {
    let Registry::Database(database) = registry::current()? else {
        return Ok(Outcome::Skipped(
            "The session registry driver keeps no note of announcements: only the database \
             driver does."
                .to_owned(),
        ));
    };

    let found = database
        .on(async {
            database
                .table()
                .select([
                    "announced_at",
                    "end_reason",
                    "announce_attempts",
                    "announce_after",
                ])
                .filter(db::raw!("1 = 0"))
                .pluck::<Option<i64>>("announce_attempts")
                .await
        })
        .await;

    Ok(match found {
        Ok(_) => Outcome::Passed,
        Err(_) => Outcome::Failed(
            "The sessions table is missing the columns that note which ended sessions were \
             announced (announced_at, end_reason, announce_attempts, announce_after). Run \
             Keyring's migrations."
                .to_owned(),
        ),
    })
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
