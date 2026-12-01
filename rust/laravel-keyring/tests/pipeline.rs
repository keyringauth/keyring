//! What an application decides for itself about signing in: a policy
//! closure, as the PHP package's `Keyring::require()` takes one, and steps
//! of its own in the pipeline, as `Keyring::pipeline()` takes them, with
//! the risk engine's `assess()` and `enforce()` for a step that replaces
//! Keyring's own risk step.

mod support;

use std::sync::Arc;

use laravel::Application;
use laravel::testing::prelude::*;
use laravel_keyring::events::Purpose;
use laravel_keyring::pipeline::{self, Context, Flow, Handling, Step};
use laravel_keyring::risk::{self, Assessing, Assessment, Checkpoint, Finding, Signal};
use laravel_keyring::{KeyringConfig, KeyringServiceProvider, Requirement, policy};

use self::support::passkey::VirtualPasskey;
use self::support::{Browser, MORPH_CLASS, PASSWORD, User, Users, code, totp, user};

const EMAIL: &str = "taylor@example.test";

/// A signal of the application's own, which always finds `score`.
#[derive(Debug)]
struct Always(u32);

impl Signal for Always {
    fn assess<'a>(&'a self, _: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move { Ok(Some(Finding::new("always", self.0, "Always."))) })
    }
}

fn with(
    keyring: impl FnOnce(&mut KeyringConfig) + 'static,
    provider: impl FnOnce(KeyringServiceProvider<Users>) -> KeyringServiceProvider<Users>,
) -> Application {
    let app = support::configure_with(keyring, provider).create();
    app.freeze_second();
    app
}

/// Three kinds of factor, which a passkey alone never is.
fn three_steps() -> Application {
    with(
        |_| {},
        |provider| provider.policy(|_, _| Requirement::steps(3)),
    )
}

#[laravel::test(app = three_steps)]
async fn a_passkey_alone_goes_on_to_the_challenge_when_the_policy_asks_for_more(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await
        .assert_status(202)
        .assert_json_path("status", "challenge");
    assert!(!browser.signed_in().await);

    // The password is what's left.
    browser
        .get("/login/challenge")
        .await
        .assert_ok()
        .assert_json_path("props.factor", "password");
    browser
        .post("/login/challenge/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();
    assert!(browser.signed_in().await);

    Ok(())
}

/// The policy sees what the attempt has proved, asked again with every
/// answer: here, three kinds of factor until the authenticator app is in,
/// which two can never meet, and then one.
fn counting() -> Application {
    with(
        |_| {},
        |provider| {
            provider.policy(|_, attempt: &policy::Attempt| {
                assert_eq!(attempt.purpose, Purpose::Login);

                if attempt
                    .verifications
                    .iter()
                    .any(|proved| proved.factor == "totp")
                {
                    Requirement::aal1()
                } else {
                    Requirement::steps(3)
                }
            })
        },
    )
}

#[laravel::test(app = counting)]
async fn the_policy_is_asked_again_with_each_answer(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    Ok(())
}

/// A user the policy asks two factors of, whatever they've enrolled.
fn strict() -> Application {
    with(
        |_| {},
        |provider| provider.policy(|_, _| Requirement::aal2()),
    )
}

#[laravel::test(app = strict)]
async fn removing_an_authenticator_asks_the_closure_what_is_left_has_to_meet(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let row = totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    // The password alone couldn't sign in under the policy.
    let answer = browser.delete(&format!("/user/authenticators/{row}")).await;
    answer.assert_unprocessable();
    assert_eq!(
        answer.json()["errors"]["authenticator"][0],
        "You need to keep at least one way to sign in that meets your account's security requirements."
    );

    Ok(())
}

/// Refuses the authenticator app's answers, as a wrong code is refused.
#[derive(Debug)]
struct RefuseCodes;

impl Step for RefuseCodes {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            assert!(context.user::<User>().is_some());

            Ok(if context.factor == "totp" {
                Flow::Fail
            } else {
                Flow::Next
            })
        })
    }
}

fn refusing_codes() -> Application {
    with(
        |_| {},
        |provider| {
            provider.pipeline(|steps| steps.before(pipeline::DETERMINE_REQUIREMENT, RefuseCodes))
        },
    )
}

#[laravel::test(app = refusing_codes)]
async fn a_step_of_the_applications_own_refuses_a_right_answer_as_a_wrong_one(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The password goes through it too.
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    let answer = browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await;
    answer.assert_unprocessable();
    assert_eq!(
        answer.json()["errors"]["code"][0],
        "That didn't work. Check it and try again."
    );
    assert!(!browser.signed_in().await);

    Ok(())
}

/// Keyring's own risk step, replaced by one that runs the signals with the
/// risk engine and asks for another factor for the `always` finding, which
/// Keyring's own response would let through at its score.
#[derive(Debug)]
struct StepUpWhenAlways;

impl Step for StepUpWhenAlways {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            let config = laravel::config().section::<KeyringConfig>().clone();
            let user = context.user::<User>().expect("the app's user").clone();
            let found = {
                let assessment =
                    Assessment::for_user(Checkpoint::Login, context.request, &user, &config)?;

                risk::assess(&assessment).await?
            };
            let action = risk::enforce::<Users>(&user, &found, Checkpoint::Login).await?;

            context.attempt.step_up = action.step_up || found.has("always");
            context.attempt.risk = Some(found);

            Ok(if action.deny { Flow::Fail } else { Flow::Next })
        })
    }
}

fn replaced_risk() -> Application {
    with(
        |keyring| keyring.risk.signals = vec![Arc::new(Always(10))],
        |provider| {
            provider
                .policy(|_, _| Requirement::aal1())
                .pipeline(|steps| steps.replace(pipeline::ASSESS_RISK, StepUpWhenAlways))
        },
    )
}

#[laravel::test(app = replaced_risk)]
async fn a_step_that_replaces_the_risk_step_can_ask_for_another_factor(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // The policy asks only the password, but the step asked for more.
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    Ok(())
}

fn without_risk() -> Application {
    with(
        |keyring| keyring.risk.signals = vec![Arc::new(Always(90))],
        |provider| provider.pipeline(|steps| steps.remove(pipeline::ASSESS_RISK)),
    )
}

#[laravel::test(app = without_risk)]
async fn removing_the_risk_step_leaves_the_signals_unasked(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // A critical risk would refuse it.
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    assert_eq!(
        pipeline::names(),
        [
            "EnsureNotThrottled",
            "VerifyFactor",
            "ResolveDevice",
            "EnsureNotRiskLocked",
            "DetermineRequirement",
            "CompleteAttempt",
        ]
    );

    Ok(())
}
