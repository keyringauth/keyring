//! Keyring's gates on a route whose user a request guard gives
//! (`Authenticate::via()`), where the browser session can be someone
//! else's: what that session proved doesn't count for the guard's user, as
//! the PHP package reads proofs through its session guard alone.

use crate::support;

use laravel::Application;
use laravel::testing::prelude::*;

use self::support::{Browser, MORPH_CLASS, PASSWORD, code, totp, user};

const ATTACKER: &str = "attacker@example.test";
const VICTIM: &str = "victim@example.test";

/// The routes, each with the request guard ahead of the gate.
const ROUTES: [&str; 2] = ["/via/fresh", "/via/aal2"];

fn app() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

/// Signed in with the password and the authenticator app, so the session
/// holds a fresh AAL2.
async fn signed_in_with_totp<'a>(app: &'a Application, email: &str) -> Browser<'a> {
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(email, PASSWORD).await.assert_status(202);
    browser.get("/login/challenge").await.assert_ok();
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();
    browser
}

#[laravel::test(app = app)]
async fn another_accounts_session_proves_nothing_for_the_request_guards_user(
    app: Application,
) -> laravel::Result<()> {
    let attacker = user(ATTACKER).await?;
    totp(attacker, MORPH_CLASS).await?;
    let victim = user(VICTIM).await?;
    totp(victim, MORPH_CLASS).await?;
    let mut browser = signed_in_with_totp(&app, ATTACKER).await;

    for route in ROUTES {
        // The session's own user gets through: it proved enough.
        let own = browser
            .send(app.get(route).header("x-test-key", attacker.to_string()))
            .await;
        own.assert_ok();
        assert_eq!(own.text(), attacker.to_string(), "{route}");

        // The victim's key on the attacker's session doesn't.
        let theirs = browser
            .send(
                app.get(route)
                    .header("accept", "application/json")
                    .header("x-test-key", victim.to_string()),
            )
            .await;
        assert_eq!(theirs.status().as_u16(), 423, "{route}: {}", theirs.text());
        assert_ne!(theirs.text(), victim.to_string(), "{route}");
    }

    Ok(())
}

#[laravel::test(app = app)]
async fn a_session_that_proved_too_little_is_asked_to_confirm_behind_a_request_guard(
    app: Application,
) -> laravel::Result<()> {
    let attacker = user(ATTACKER).await?;
    let mut browser = Browser::new(&app, "Browser 1");
    browser.sign_in(ATTACKER, PASSWORD).await.assert_ok();
    // Past the 15 minutes the sign in counts as a fresh verification.
    app.travel(std::time::Duration::from_secs(16 * 60));

    for route in ROUTES {
        let answer = browser
            .send(
                app.get(route)
                    .header("accept", "application/json")
                    .header("x-test-key", attacker.to_string()),
            )
            .await;
        assert!(
            matches!(answer.status().as_u16(), 403 | 423),
            "{route}: {} {}",
            answer.status(),
            answer.text()
        );
    }

    Ok(())
}
