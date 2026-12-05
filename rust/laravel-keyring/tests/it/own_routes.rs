//! Keyring's checks on routes of the application's own: signed links
//! (`ValidateSignature`, the PHP package's `keyring.signed`) and the
//! `keyring` limiter (`ThrottleForms`, `keyring.throttle`).

use crate::support;

use laravel::Application;
use laravel::db;
use laravel::http::StatusCode;
use laravel::testing::prelude::*;
use laravel_keyring::http::{ThrottleForms, ValidateSignature};

use self::support::{Browser, User};

async fn accepted() -> StatusCode {
    StatusCode::NO_CONTENT
}

fn app() -> Application {
    let app = support::configure(|keyring| keyring.limits.guest_forms = Some(2))
        .with_routing(|routing, _| {
            routing.web(|route| {
                route
                    .middleware(ValidateSignature::<User>::relative("invitations.accept"))
                    .group(|route| {
                        route.get("/invitations/{invitation}", accepted);
                    });
                route
                    .middleware(ValidateSignature::<User>::absolute("invitations.absolute"))
                    .group(|route| {
                        route.get("/absolute/{invitation}", accepted);
                    });
                route
                    .middleware(ThrottleForms::<User>::new("feedback.store"))
                    .group(|route| {
                        route.post("/feedback", accepted);
                    });
            });
        })
        .create();
    app.freeze_second();
    app
}

fn now() -> i64 {
    laravel::now().timestamp().as_second()
}

async fn refused() -> laravel::Result<Vec<serde_json::Value>> {
    db::query!("SELECT meta FROM keyring_events WHERE type = 'link_refused' ORDER BY id")
        .select()
        .await?
        .iter()
        .map(|row| row.try_get::<serde_json::Value>("meta"))
        .collect()
}

#[laravel::test(app = app)]
async fn a_link_signed_relative_to_the_site_opens_until_it_changes_or_expires(
    app: Application,
) -> laravel::Result<()> {
    let link =
        laravel_keyring::sign_link("/invitations/7", &[("team", "3".to_owned())], now() + 60)?;
    assert!(link.starts_with("/invitations/7?expires="));

    let mut browser = Browser::new(&app, "Browser 1");
    browser.get(&link).await.assert_status(204);

    // Changed, it's refused and on record.
    browser
        .get(&link.replace("team=3", "team=4"))
        .await
        .assert_status(403);

    // Out of date, it's refused as expired.
    app.travel(std::time::Duration::from_secs(61));
    browser.get(&link).await.assert_status(403);

    assert_eq!(
        refused().await?,
        [
            json!({ "link": "invitations.accept", "reason": "signature" }),
            json!({ "link": "invitations.accept", "reason": "expired" }),
        ]
    );

    Ok(())
}

#[laravel::test(app = app)]
async fn a_link_signed_over_the_whole_url_needs_its_origin(
    app: Application,
) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");
    let relative = laravel_keyring::sign_link("/absolute/7", &[], now() + 60)?;

    // Signed without the origin, it's refused where the origin is asked for.
    browser.get(&relative).await.assert_status(403);

    let root = laravel::url::to("/");
    let absolute = laravel_keyring::sign_link(
        &format!("{}/absolute/7", root.trim_end_matches('/')),
        &[],
        now() + 60,
    )?;
    let path = absolute
        .strip_prefix(root.trim_end_matches('/'))
        .expect("the link starts at the site");
    browser.get(path).await.assert_status(204);

    Ok(())
}

#[laravel::test(app = app)]
async fn the_keyring_limiter_counts_a_guests_address(app: Application) -> laravel::Result<()> {
    let mut browser = Browser::new(&app, "Browser 1");

    browser
        .post("/feedback", json!({}))
        .await
        .assert_status(204);
    browser
        .post("/feedback", json!({}))
        .await
        .assert_status(204);
    browser
        .post("/feedback", json!({}))
        .await
        .assert_status(429);

    let limited = db::query!("SELECT COUNT(*) FROM keyring_events WHERE type = 'rate_limited'")
        .scalar::<i64>()
        .await?;
    assert_eq!(limited, Some(1));

    Ok(())
}
