//! What an application decides for itself about signing in: a policy
//! closure, as the PHP package's `Keyring::require()` takes one, and steps
//! of its own in the pipeline, as `Keyring::pipeline()` takes them, with
//! the risk engine's `assess()` and `enforce()` for a step that replaces
//! Keyring's own risk step.

use crate::support;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use laravel::Application;
use laravel::testing::prelude::*;
use laravel::{db, event};
use laravel_keyring::events::{FactorFailed, Purpose};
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

/// A signal that notes, each time it runs, whether it was shown an attempt
/// and whether it took the browser for a new one.
#[derive(Debug)]
struct Probe(&'static Mutex<Vec<(bool, bool)>>);

impl Signal for Probe {
    fn assess<'a>(&'a self, assessment: &'a Assessment<'a>) -> Assessing<'a> {
        Box::pin(async move {
            self.0
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .push((assessment.attempt.is_some(), assessment.is_new_device()));

            Ok(Some(Finding::new("always", 10, "Always.")))
        })
    }
}

/// Keyring's own risk step, replaced by one that runs the signals with the
/// risk engine once per sign in, and asks for another factor for the
/// `always` finding, which Keyring's own response would let through at its
/// score.
#[derive(Debug)]
struct StepUpWhenAlways;

impl Step for StepUpWhenAlways {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            if context.attempt.purpose != Purpose::Login || context.attempt.risk.is_some() {
                return Ok(Flow::Next);
            }

            let config = laravel::config().section::<KeyringConfig>().clone();
            let found = risk::assess(&Assessment::of_step(context, &config)).await?;
            let user = context.user::<User>().expect("the app's user").clone();
            let action = risk::enforce::<Users>(&user, &found, Checkpoint::Login).await?;

            context.attempt.step_up = action.step_up || found.has("always");
            context.attempt.risk = Some(found);

            Ok(if action.deny { Flow::Fail } else { Flow::Next })
        })
    }
}

static REPLACED: Mutex<Vec<(bool, bool)>> = Mutex::new(Vec::new());

fn replaced_risk() -> Application {
    with(
        |keyring| keyring.risk.signals = vec![Arc::new(Probe(&REPLACED))],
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
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    // Once, at the password, with the attempt and the new browser: the
    // answer on the challenge page ran the step again, and it held back.
    assert_eq!(
        *REPLACED.lock().unwrap_or_else(PoisonError::into_inner),
        [(true, true)]
    );

    Ok(())
}

static WITHOUT_DEVICES: Mutex<Vec<(bool, bool)>> = Mutex::new(Vec::new());

fn without_resolving_devices() -> Application {
    with(
        |keyring| keyring.risk.signals = vec![Arc::new(Probe(&WITHOUT_DEVICES))],
        |provider| provider.pipeline(|steps| steps.remove(pipeline::RESOLVE_DEVICE)),
    )
}

#[laravel::test(app = without_resolving_devices)]
async fn without_the_device_step_no_browser_is_new(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;

    Browser::new(&app, "Browser 1")
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    assert_eq!(
        *WITHOUT_DEVICES
            .lock()
            .unwrap_or_else(PoisonError::into_inner),
        [(true, false)]
    );

    Ok(())
}

/// Keyring's own device step, replaced by one that looks the device up the
/// same way.
#[derive(Debug)]
struct OwnDeviceLookup;

impl Step for OwnDeviceLookup {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            if !context.attempt.device_resolved() {
                let user = context.user::<User>().expect("the app's user").clone();
                let device = policy::find_device(context.request, &user).await?;
                context.attempt.resolve_device(device);
            }

            Ok(Flow::Next)
        })
    }
}

static OWN_LOOKUP: Mutex<Vec<(bool, bool)>> = Mutex::new(Vec::new());

fn own_device_lookup() -> Application {
    with(
        |keyring| keyring.risk.signals = vec![Arc::new(Probe(&OWN_LOOKUP))],
        |provider| {
            provider.pipeline(|steps| steps.replace(pipeline::RESOLVE_DEVICE, OwnDeviceLookup))
        },
    )
}

#[laravel::test(app = own_device_lookup)]
async fn a_step_that_replaces_the_device_step_resolves_the_device(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // New the first time, known the second.
    assert_eq!(
        *OWN_LOOKUP.lock().unwrap_or_else(PoisonError::into_inner),
        [(true, true), (true, false)]
    );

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

#[tokio::test]
async fn a_refused_change_to_the_pipeline_stops_the_application_booting() {
    for change in [
        (|steps: pipeline::Steps| steps.remove(pipeline::ENSURE_NOT_RISK_LOCKED))
            as fn(pipeline::Steps) -> pipeline::Steps,
        |steps| steps.before(pipeline::VERIFY_FACTOR, RefuseCodes),
        |steps| steps.after("Nowhere", RefuseCodes),
    ] {
        let app =
            support::configure_with(|_| {}, move |provider| provider.pipeline(change)).create();

        let error = app.boot().await.expect_err("a refused change can't boot");

        assert!(error.to_string().contains("Keyring: Step ["), "{error}");
    }
}

/// Whether the policy is lenient: flipped by the test between the password
/// and the challenge page.
static LENIENT: AtomicBool = AtomicBool::new(false);

fn changing_its_mind() -> Application {
    with(
        |_| {},
        |provider| {
            provider.policy(|_, _| {
                if LENIENT.load(Ordering::SeqCst) {
                    Requirement::aal1()
                } else {
                    Requirement::aal2().if_enrolled()
                }
            })
        },
    )
}

#[laravel::test(app = changing_its_mind)]
async fn the_challenge_page_offers_what_the_last_answer_decided(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    // The policy now asks only the password, which was proved, but it's
    // only asked again after the next proof, as the PHP package's
    // `ChallengeController` shows and sends from the attempt's requirement.
    LENIENT.store(true, Ordering::SeqCst);

    browser
        .get("/login/challenge")
        .await
        .assert_ok()
        .assert_json_path("props.factor", "totp");
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    assert!(browser.signed_in().await);

    Ok(())
}

/// What the policy was shown: "remember me", whether the browser was new,
/// whether risk stepped up, and whether the device was looked for and found.
type Shown = (bool, bool, bool, bool, bool);

static SHOWN: Mutex<Vec<Shown>> = Mutex::new(Vec::new());

fn showing() -> Application {
    with(
        |keyring| keyring.risk.signals = vec![Arc::new(Always(30))],
        |provider| {
            provider.policy(|_, attempt: &policy::Attempt| {
                SHOWN.lock().unwrap_or_else(PoisonError::into_inner).push((
                    attempt.remember,
                    attempt.is_new_device(),
                    attempt.step_up,
                    attempt.device_resolved(),
                    attempt.device().is_some(),
                ));

                Requirement::aal1()
            })
        },
    )
}

#[laravel::test(app = showing)]
async fn the_policy_is_shown_remember_me_a_new_device_and_risk(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // Risk stepped up, so the code is asked for whatever the policy says.
    browser
        .post(
            "/login",
            json!({ "email": EMAIL, "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    let shown = SHOWN.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert_eq!(
        shown,
        [
            (true, true, true, true, false),
            (true, true, true, true, false)
        ]
    );

    Ok(())
}

/// Whether the device was looked for, and found, each time the policy was
/// asked.
static FRESH: Mutex<Vec<(bool, bool)>> = Mutex::new(Vec::new());

fn fresh_under_a_closure() -> Application {
    with(
        |_| {},
        |provider| {
            provider.policy(|_, attempt: &policy::Attempt| {
                FRESH
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((attempt.device_resolved(), attempt.device().is_some()));

                Requirement::aal2().if_enrolled()
            })
        },
    )
}

#[laravel::test(app = fresh_under_a_closure)]
async fn a_fresh_verification_asks_the_closure_about_this_browser_and_an_unknown_one(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    FRESH.lock().unwrap_or_else(PoisonError::into_inner).clear();

    app.travel(std::time::Duration::from_secs(6 * 60));
    browser
        .get("/danger")
        .await
        .assert_status(423)
        .assert_json_path("page", "confirm");

    let asked = FRESH.lock().unwrap_or_else(PoisonError::into_inner).clone();
    assert!(asked.contains(&(true, true)), "{asked:?}");
    assert!(asked.contains(&(false, false)), "{asked:?}");

    Ok(())
}

/// Refuses every verification of `0`'s factor, and every confirm when `1`.
#[derive(Debug)]
struct Refuse(&'static str, bool);

impl Step for Refuse {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            let confirm = self.1 && context.attempt.purpose == Purpose::Confirm;

            Ok(if context.factor == self.0 || confirm {
                Flow::Fail
            } else {
                Flow::Next
            })
        })
    }
}

fn refusing_passkeys() -> Application {
    with(
        |_| {},
        |provider| {
            provider
                .pipeline(|steps| steps.after(pipeline::RESOLVE_DEVICE, Refuse("passkey", false)))
        },
    )
}

#[laravel::test(app = refusing_passkeys)]
async fn a_step_runs_for_a_passkey_alone(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let options = browser.get("/login/passkey/options").await.json()["options"].clone();
    let answer = browser
        .post(
            "/login/passkey",
            json!({ "credential": key.assert(&options) }),
        )
        .await;
    answer.assert_unprocessable();
    assert_eq!(
        answer.json()["errors"]["credential"][0],
        "These credentials do not match our records."
    );
    assert!(!browser.signed_in().await);

    Ok(())
}

fn refusing_confirms() -> Application {
    with(
        |_| {},
        |provider| {
            provider.pipeline(|steps| steps.after(pipeline::RESOLVE_DEVICE, Refuse("", true)))
        },
    )
}

#[laravel::test(app = refusing_confirms)]
async fn a_step_runs_for_a_confirm(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    app.travel(std::time::Duration::from_secs(6 * 60));
    browser.get("/danger").await.assert_status(423);
    browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await
        .assert_unprocessable();
    browser.get("/danger").await.assert_status(423);

    Ok(())
}

fn refusing_passwords() -> Application {
    with(
        |_| {},
        |provider| {
            provider
                .pipeline(|steps| steps.after(pipeline::RESOLVE_DEVICE, Refuse("password", false)))
        },
    )
}

#[laravel::test(app = refusing_passwords)]
async fn a_steps_refusal_counts_against_the_limits_without_saying_the_factor_failed(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let events = event::fake().only::<FactorFailed<User>>();
    let mut browser = Browser::new(&app, "Browser 1");

    for _ in 0..5 {
        browser
            .sign_in(EMAIL, PASSWORD)
            .await
            .assert_unprocessable();
    }
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(429);

    // The password was right every time.
    events.assert_not_dispatched::<FactorFailed<User>>();

    Ok(())
}

#[laravel::test(app = three_steps)]
async fn remember_me_and_trust_carry_from_a_passkey_to_the_challenge(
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
            json!({ "credential": key.assert(&options), "remember": true, "trust": true }),
        )
        .await
        .assert_status(202);
    browser
        .post("/login/challenge/password", json!({ "password": PASSWORD }))
        .await
        .assert_ok();

    assert!(browser.cookie("remember_web").is_some());
    let listed = browser.get("/user/devices").await.json();
    assert_eq!(listed["devices"][0]["trusted"], true);

    Ok(())
}

/// Whether the policy took the browser for a new one, and was shown its
/// device, each time it was asked.
static GONE: Mutex<Vec<(bool, bool)>> = Mutex::new(Vec::new());

fn watching_devices() -> Application {
    with(
        |_| {},
        |provider| {
            provider.policy(|_, attempt: &policy::Attempt| {
                GONE.lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .push((attempt.is_new_device(), attempt.device().is_some()));

                Requirement::aal2().if_enrolled()
            })
        },
    )
}

#[laravel::test(app = watching_devices)]
async fn a_device_signed_out_mid_sign_in_is_no_longer_shown_and_the_browser_isnt_new(
    app: Application,
) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    browser.post("/logout", json!({})).await.assert_no_content();
    app.travel(std::time::Duration::from_secs(30));

    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    let now = signed_out_now();
    db::query!("UPDATE keyring_devices SET revoked_at = {now}")
        .update()
        .await?;
    GONE.lock().unwrap_or_else(PoisonError::into_inner).clear();

    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    assert_eq!(
        *GONE.lock().unwrap_or_else(PoisonError::into_inner),
        [(false, false)]
    );

    Ok(())
}

fn signed_out_now() -> laravel::time::civil::DateTime {
    laravel::time::tz::Offset::UTC.to_datetime(laravel::now().timestamp())
}

/// Locks out any factor matching `factor` with `retry_after`, optionally
/// returning `Flow::Next` to prove `context.lockout()` alone halts the
/// pipeline.
#[derive(Debug)]
struct LockOutStep {
    factor: &'static str,
    retry_after: Option<std::time::Duration>,
    return_next: bool,
}

impl Step for LockOutStep {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            if context.factor == self.factor {
                let flow = context.lockout(self.retry_after);
                return Ok(if self.return_next { Flow::Next } else { flow });
            }
            Ok(Flow::Next)
        })
    }
}

/// Records whether any step after the lockout step ran.
#[derive(Debug)]
struct MarkReached(&'static AtomicBool);

impl Step for MarkReached {
    fn handle<'a>(&'a self, _context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            self.0.store(true, Ordering::SeqCst);
            Ok(Flow::Next)
        })
    }
}

static REACHED_AFTER_LOCKOUT: AtomicBool = AtomicBool::new(false);

fn locking_out_for_sixty_seconds() -> Application {
    with(
        |keyring| {
            // Very low failure limit so any accidental failure count would
            // lock the account immediately on a second attempt.
            keyring.limits.consecutive = Some(1);
        },
        |provider| {
            provider.pipeline(|steps| {
                steps
                    .before(
                        pipeline::DETERMINE_REQUIREMENT,
                        LockOutStep {
                            factor: "password",
                            retry_after: Some(std::time::Duration::from_secs(60)),
                            return_next: false,
                        },
                    )
                    .before(
                        pipeline::DETERMINE_REQUIREMENT,
                        LockOutStep {
                            factor: "passkey",
                            retry_after: Some(std::time::Duration::from_secs(60)),
                            return_next: false,
                        },
                    )
                    .before(
                        pipeline::DETERMINE_REQUIREMENT,
                        MarkReached(&REACHED_AFTER_LOCKOUT),
                    )
            })
        },
    )
}

#[laravel::test(app = locking_out_for_sixty_seconds)]
async fn a_step_can_lock_out_an_attempt_without_counting_a_failure(
    app: Application,
) -> laravel::Result<()> {
    use laravel_keyring::events::{AccountLocked, FactorVerified};

    let id = user(EMAIL).await?;
    let mut key = VirtualPasskey::new();
    key.add_to(id).await?;

    let events = event::fake()
        .only::<FactorFailed<User>>()
        .only::<AccountLocked<User>>()
        .only::<FactorVerified<User>>();

    REACHED_AFTER_LOCKOUT.store(false, Ordering::SeqCst);

    // Password sign-in locked out for 60s.
    let mut browser = Browser::new(&app, "Browser 1");
    let answer = browser.sign_in(EMAIL, PASSWORD).await;
    answer
        .assert_status(429)
        .assert_json_path("reason", "throttled")
        .assert_json_path(
            "errors.email.0",
            "Too many login attempts. Please try again in 60 seconds.",
        );
    assert!(!browser.signed_in().await);
    assert!(!REACHED_AFTER_LOCKOUT.load(Ordering::SeqCst));
    events.assert_dispatched::<FactorVerified<User>>();
    events.assert_not_dispatched::<FactorFailed<User>>();
    events.assert_not_dispatched::<AccountLocked<User>>();

    // Passkey sign-in locked out for 60s too.
    let opts = browser.get("/login/passkey/options").await.json()["options"].clone();
    let passkey_answer = browser
        .post("/login/passkey", json!({ "credential": key.assert(&opts) }))
        .await;
    passkey_answer
        .assert_status(429)
        .assert_json_path("reason", "throttled")
        .assert_json_path(
            "errors.credential.0",
            "Too many login attempts. Please try again in 60 seconds.",
        );
    assert!(!browser.signed_in().await);
    assert!(!REACHED_AFTER_LOCKOUT.load(Ordering::SeqCst));
    events.assert_not_dispatched::<FactorFailed<User>>();
    events.assert_not_dispatched::<AccountLocked<User>>();

    // Security log recorded both lockouts (dispatched via the real Lockout event).
    let log_count = db::query!("SELECT COUNT(*) FROM keyring_events WHERE type = 'locked_out'")
        .scalar::<i64>()
        .await?;
    assert_eq!(log_count, Some(2));

    // A second password attempt is still throttled (not permanently locked),
    // proving consecutive failures were not incremented.
    let again = browser.sign_in(EMAIL, PASSWORD).await;
    again
        .assert_status(429)
        .assert_json_path("reason", "throttled");

    Ok(())
}

fn locking_out_indefinitely_on_totp_and_confirm() -> Application {
    with(
        |_| {},
        |provider| {
            provider.pipeline(|steps| {
                steps.before(
                    pipeline::DETERMINE_REQUIREMENT,
                    LockOutStep {
                        factor: "totp",
                        retry_after: None,
                        return_next: true,
                    },
                )
            })
        },
    )
}

#[laravel::test(app = locking_out_indefinitely_on_totp_and_confirm)]
async fn a_step_locking_out_a_second_factor_answers_factor_locked_even_when_returning_next(
    app: Application,
) -> laravel::Result<()> {
    use laravel_keyring::events::Lockout;

    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;

    let events = event::fake().only::<Lockout>();

    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);

    let answer = browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await;
    answer
        .assert_status(429)
        .assert_json_path("reason", "factor_locked");
    assert_eq!(answer.header("retry-after"), None);
    assert!(!browser.signed_in().await);

    events.assert_dispatched_where(|e: &Lockout| e.factor == "totp" && e.retry_after.is_none());

    Ok(())
}

fn locking_out_confirm_password() -> Application {
    with(
        |_| {},
        |provider| {
            provider.pipeline(|steps| {
                steps.before(
                    pipeline::DETERMINE_REQUIREMENT,
                    LockOutStep {
                        factor: "password",
                        retry_after: None,
                        return_next: false,
                    },
                )
            })
        },
    )
}

#[laravel::test(app = locking_out_confirm_password)]
async fn a_step_locking_out_a_primary_factor_answers_account_locked(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    let answer = browser.sign_in(EMAIL, PASSWORD).await;
    answer
        .assert_status(429)
        .assert_json_path("reason", "account_locked");
    assert_eq!(answer.header("retry-after"), None);
    assert!(!browser.signed_in().await);

    Ok(())
}

/// Locks out confirm attempts for `factor` with `retry_after`.
#[derive(Debug)]
struct LockOutConfirmStep {
    factor: &'static str,
    retry_after: Option<std::time::Duration>,
}

impl Step for LockOutConfirmStep {
    fn handle<'a>(&'a self, context: &'a mut Context<'_>) -> Handling<'a> {
        Box::pin(async move {
            if context.attempt.purpose == Purpose::Confirm && context.factor == self.factor {
                return Ok(context.lockout(self.retry_after));
            }
            Ok(Flow::Next)
        })
    }
}

fn locking_out_on_confirm_step() -> Application {
    with(
        |_| {},
        |provider| {
            provider.pipeline(|steps| {
                steps.before(
                    pipeline::DETERMINE_REQUIREMENT,
                    LockOutConfirmStep {
                        factor: "password",
                        retry_after: Some(std::time::Duration::from_secs(45)),
                    },
                )
            })
        },
    )
}

#[laravel::test(app = locking_out_on_confirm_step)]
async fn a_step_can_lock_out_a_confirm_attempt(app: Application) -> laravel::Result<()> {
    use laravel_keyring::events::Lockout;

    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    // Age past changes_fresh_for (15 minutes) so a confirm is required.
    app.travel(std::time::Duration::from_secs(16 * 60));
    browser.delete("/user/sessions").await.assert_status(423);

    let events = event::fake().only::<Lockout>().only::<FactorFailed<User>>();

    let answer = browser
        .post("/confirm/password", json!({ "password": PASSWORD }))
        .await;
    answer
        .assert_status(429)
        .assert_json_path("reason", "throttled")
        .assert_json_path(
            "errors.password.0",
            "Too many login attempts. Please try again in 45 seconds.",
        );

    events
        .assert_dispatched_where(|e: &Lockout| e.factor == "password" && e.retry_after == Some(45));
    events.assert_not_dispatched::<FactorFailed<User>>();

    // The session is still not freshly confirmed.
    browser.delete("/user/sessions").await.assert_status(423);

    Ok(())
}
