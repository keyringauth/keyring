//! Where the security emails say a request came from, as the PHP package's
//! `SecurityNotice::$location` and `place()` have it: the town, region and
//! country `devices.locator` gave, as a `Location` line after the device.

use crate::support;

use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use laravel::Application;
use laravel::http::Request;
use laravel::notification;
use laravel::testing::prelude::*;
use laravel_keyring::KeyringConfig;
use laravel_keyring::location::{FakeLocator, LocatesIps, Locating};
use laravel_keyring::notifications::{NoticeKind, SecurityNotice};
use serde_json::Value;

use self::support::{Browser, PASSWORD, user};

const EMAIL: &str = "taylor@example.test";
const FIREFOX: &str =
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:125.0) Gecko/20100101 Firefox/125.0";

/// A locator that gives whatever it's told, `null` for nothing.
#[derive(Debug)]
struct Gives(Value);

impl LocatesIps for Gives {
    fn locate<'a>(&'a self, _: &'a Request) -> Locating<'a> {
        Box::pin(async move { Ok(self.0.as_object().cloned()) })
    }
}

/// A locator whose database is missing.
#[derive(Debug)]
struct Failing;

#[derive(Debug)]
struct GeoIpMissing;

impl std::fmt::Display for GeoIpMissing {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("GeoIP database missing")
    }
}

impl std::error::Error for GeoIpMissing {}

impl LocatesIps for Failing {
    fn locate<'a>(&'a self, _: &'a Request) -> Locating<'a> {
        Box::pin(async move { Err(laravel::Error::from(GeoIpMissing)) })
    }
}

/// How often each test's [`Counting`] was asked: the tests run side by
/// side.
static ASKED_WHILE_OFF: AtomicUsize = AtomicUsize::new(0);
static ASKED_WHILE_ON: AtomicUsize = AtomicUsize::new(0);

/// A locator that counts how often it's asked.
#[derive(Debug)]
struct Counting(&'static AtomicUsize);

impl LocatesIps for Counting {
    fn locate<'a>(&'a self, _: &'a Request) -> Locating<'a> {
        self.0.fetch_add(1, Ordering::SeqCst);

        Box::pin(async move { Ok(serde_json::json!({ "country": "GB" }).as_object().cloned()) })
    }
}

fn locating_with(
    locator: impl LocatesIps,
    more: impl FnOnce(&mut KeyringConfig) + 'static,
) -> Application {
    let app = support::configure(move |keyring| {
        keyring.devices.locator = Some(Arc::new(locator));
        more(keyring);
    })
    .create();
    app.freeze_second();
    app
}

fn fake(location: Value) -> FakeLocator {
    FakeLocator::new([location]).unwrap()
}

/// Sign in from a browser the account hasn't used, and give back the new
/// device notice that sends.
async fn notice_of_new_sign_in(app: &Application) -> laravel::Result<SecurityNotice> {
    let notifications = notification::fake();
    user(EMAIL).await?;
    Browser::new(app, FIREFOX)
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    let notice = notifications
        .sent::<SecurityNotice>()
        .iter()
        .map(|sent| sent.notification().clone())
        .find(|notice| notice.kind == NoticeKind::NewDevice)
        .expect("the new device email");

    Ok(notice)
}

/// The text and the HTML of Keyring's own email for the notice.
fn text(notice: &SecurityNotice) -> String {
    let email = laravel::mail::render(notice.message()).expect("the email");

    format!(
        "{}\n---\n{}",
        email.text().unwrap_or_default(),
        email.html().unwrap_or_default()
    )
}

fn leeds() -> Application {
    locating_with(
        fake(
            json!({ "city": "Leeds", "region": "England", "country": "GB", "latitude": 53.8, "longitude": -1.55 }),
        ),
        |_| {},
    )
}

#[laravel::test(app = leeds)]
async fn it_says_where_a_sign_in_came_from_as_near_the_town_the_locator_gave(
    app: Application,
) -> laravel::Result<()> {
    let notice = notice_of_new_sign_in(&app).await?;

    assert_eq!(
        notice.location.clone().map(Value::Object),
        Some(json!({ "city": "Leeds", "region": "England", "country": "GB" }))
    );
    assert_eq!(
        notice.place().as_deref(),
        Some("near Leeds, United Kingdom")
    );
    assert!(
        text(&notice).contains(
            "Device: Firefox on Windows\n\nLocation: near Leeds, United Kingdom\n\nIP address: 127.0.0.1"
        ),
        "{}",
        text(&notice)
    );
    assert!(text(&notice).contains("<p>Location: near Leeds, United Kingdom</p>"));

    Ok(())
}

fn giving_more() -> Application {
    locating_with(
        Gives(json!({
            "city": "Leeds",
            "country": "GB",
            "latitude": 53.8,
            "longitude": -1.55,
            "postcode": "LS1 4DY",
            "region": { "not": "text" },
        })),
        |_| {},
    )
}

#[laravel::test(app = giving_more)]
async fn it_keeps_only_the_town_region_and_country_whatever_else_the_locator_gives(
    app: Application,
) -> laravel::Result<()> {
    let notice = notice_of_new_sign_in(&app).await?;

    assert_eq!(
        notice.location.map(Value::Object),
        Some(json!({ "city": "Leeds", "country": "GB" }))
    );

    Ok(())
}

fn an_empty_city() -> Application {
    locating_with(
        Gives(json!({ "city": "", "region": "\t ", "country": "GB" })),
        |_| {},
    )
}

#[laravel::test(app = an_empty_city)]
async fn it_leaves_out_blank_parts_of_a_location(app: Application) -> laravel::Result<()> {
    let notice = notice_of_new_sign_in(&app).await?;

    assert_eq!(
        notice.location.map(Value::Object),
        Some(json!({ "country": "GB" }))
    );

    Ok(())
}

fn only_blank_parts() -> Application {
    locating_with(Gives(json!({ "city": "", "country": " " })), |_| {})
}

#[laravel::test(app = only_blank_parts)]
async fn a_location_with_only_blank_parts_is_none(app: Application) -> laravel::Result<()> {
    assert_eq!(notice_of_new_sign_in(&app).await?.location, None);

    Ok(())
}

fn tor() -> Application {
    locating_with(Gives(json!({ "country": "T1" })), |_| {})
}

#[laravel::test(app = tor)]
async fn cloudflares_tor_country_is_left_out(app: Application) -> laravel::Result<()> {
    assert_eq!(notice_of_new_sign_in(&app).await?.location, None);

    Ok(())
}

fn britain() -> Application {
    locating_with(fake(json!({ "country": "GB" })), |_| {})
}

#[laravel::test(app = britain)]
async fn it_says_only_the_country_when_that_is_all_the_locator_knows(
    app: Application,
) -> laravel::Result<()> {
    let notice = notice_of_new_sign_in(&app).await?;

    assert_eq!(notice.place().as_deref(), Some("United Kingdom"));
    assert!(text(&notice).contains("Location: United Kingdom"));

    Ok(())
}

fn no_locator() -> Application {
    let app = support::app();
    app.freeze_second();
    app
}

fn placing_nothing() -> Application {
    locating_with(Gives(Value::Null), |_| {})
}

fn only_coordinates() -> Application {
    locating_with(
        Gives(json!({ "latitude": 53.8, "longitude": -1.55 })),
        |_| {},
    )
}

async fn says_nothing_of_where(app: &Application) -> laravel::Result<()> {
    let notice = notice_of_new_sign_in(app).await?;

    assert_eq!(notice.location, None);
    assert_eq!(notice.place(), None);
    assert!(!text(&notice).contains("Location"));
    assert!(text(&notice).contains("IP address: 127.0.0.1"));

    Ok(())
}

#[laravel::test(app = no_locator)]
async fn it_says_nothing_of_where_without_a_locator(app: Application) -> laravel::Result<()> {
    says_nothing_of_where(&app).await
}

#[laravel::test(app = placing_nothing)]
async fn it_says_nothing_of_where_when_the_locator_cant_place_it(
    app: Application,
) -> laravel::Result<()> {
    says_nothing_of_where(&app).await
}

#[laravel::test(app = only_coordinates)]
async fn it_says_nothing_of_where_when_the_locator_gives_only_coordinates(
    app: Application,
) -> laravel::Result<()> {
    says_nothing_of_where(&app).await
}

fn failing() -> Application {
    locating_with(Failing, |_| {})
}

#[laravel::test(app = failing)]
async fn it_still_sends_the_email_without_a_location_when_the_locator_fails_and_reports_it(
    app: Application,
) -> laravel::Result<()> {
    let notifications = notification::fake();
    user(EMAIL).await?;

    Browser::new(&app, FIREFOX)
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok()
        .assert_reported::<GeoIpMissing>();

    let sent = notifications.sent::<SecurityNotice>();
    let notice = sent
        .iter()
        .map(|sent| sent.notification())
        .find(|notice| notice.kind == NoticeKind::NewDevice)
        .expect("the new device email");
    assert_eq!(notice.location, None);
    assert!(!text(notice).contains("Location"));

    Ok(())
}

fn keeping_no_ips() -> Application {
    locating_with(fake(json!({ "country": "GB" })), |keyring| {
        keyring.record_ips_using = Some(|_| None);
    })
}

#[laravel::test(app = keeping_no_ips)]
async fn it_leaves_out_the_ip_address_the_app_keeps_none_of_and_still_says_where(
    app: Application,
) -> laravel::Result<()> {
    let notice = notice_of_new_sign_in(&app).await?;

    assert_eq!(notice.ip, None);
    assert!(!text(&notice).contains("IP address"));
    assert!(text(&notice).contains("Location: United Kingdom"));

    Ok(())
}

fn markup() -> Application {
    locating_with(
        fake(json!({ "city": "<b>Leeds\n\nnext", "country": "GB" })),
        |_| {},
    )
}

#[laravel::test(app = markup)]
async fn it_shows_a_place_from_the_locator_as_plain_text_cut_to_one_line(
    app: Application,
) -> laravel::Result<()> {
    let notice = notice_of_new_sign_in(&app).await?;

    assert_eq!(notice.location.as_ref().unwrap()["city"], "<b>Leeds next");
    assert!(text(&notice).contains("<p>Location: near &lt;b&gt;Leeds next, United Kingdom</p>"));
    assert!(text(&notice).contains("Location: near <b>Leeds next, United Kingdom\n"));
    assert!(!text(&notice).contains("<p>Location: near <b>"));

    Ok(())
}

fn a_long_city() -> Application {
    locating_with(
        Gives(json!({ "city": "a".repeat(600), "country": "GB" })),
        |_| {},
    )
}

#[laravel::test(app = a_long_city)]
async fn it_leaves_out_a_city_past_64_characters(app: Application) -> laravel::Result<()> {
    let notice = notice_of_new_sign_in(&app).await?;

    assert_eq!(
        notice.location.map(Value::Object),
        Some(json!({ "country": "GB" }))
    );

    Ok(())
}

fn a_reversed_city() -> Application {
    locating_with(
        Gives(
            json!({ "city": "Lee\u{202E}ds\u{0007}\u{200B}", "region": "Ab\u{200C}c\u{200D}d", "country": "GB" }),
        ),
        |_| {},
    )
}

#[laravel::test(app = a_reversed_city)]
async fn it_leaves_control_and_formatting_characters_out_of_a_place_but_the_zero_width_joiners(
    app: Application,
) -> laravel::Result<()> {
    let notice = notice_of_new_sign_in(&app).await?;

    assert_eq!(
        notice.location.clone().map(Value::Object),
        Some(json!({ "city": "Leeds", "region": "Ab\u{200C}c\u{200D}d", "country": "GB" }))
    );
    assert!(!text(&notice).contains('\u{202E}'));

    Ok(())
}

fn a_domain_for_a_city() -> Application {
    locating_with(
        Gives(json!({ "city": "evil.example", "region": "Leeds" })),
        |_| {},
    )
}

#[laravel::test(app = a_domain_for_a_city)]
async fn it_leaves_out_a_city_shaped_like_a_domain(app: Application) -> laravel::Result<()> {
    let notice = notice_of_new_sign_in(&app).await?;

    assert_eq!(
        notice.location.map(Value::Object),
        Some(json!({ "region": "Leeds" }))
    );

    Ok(())
}

fn own_email() -> Application {
    locating_with(
        fake(json!({ "city": "Leeds", "country": "GB" })),
        |keyring| {
            keyring
                .notifications
                .mail(NoticeKind::NewDevice, |notice: &SecurityNotice| {
                    let country = notice
                        .location
                        .as_ref()
                        .and_then(|location| location.get("country"))
                        .and_then(Value::as_str)
                        .unwrap_or_default();

                    laravel::mail::Message::new().subject("Seen").text(format!(
                        "Seen {} ({country}).",
                        notice.place().unwrap_or_default()
                    ))
                });
        },
    )
}

#[laravel::test(app = own_email)]
async fn it_gives_the_location_to_the_apps_own_email(app: Application) -> laravel::Result<()> {
    let notifications = notification::fake();
    user(EMAIL).await?;
    Browser::new(&app, FIREFOX)
        .sign_in(EMAIL, PASSWORD)
        .await
        .assert_ok();

    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        sent.mail()
            .is_some_and(|email| email.text() == Some("Seen near Leeds, United Kingdom (GB)."))
    });

    Ok(())
}

fn counting_with_password_changes_off() -> Application {
    locating_with(Counting(&ASKED_WHILE_OFF), |keyring| {
        keyring.features.update_passwords = true;
        keyring.notifications.turn_off(NoticeKind::PasswordChanged);
    })
}

fn counting_with_password_changes_on() -> Application {
    locating_with(Counting(&ASKED_WHILE_ON), |keyring| {
        keyring.features.update_passwords = true;
    })
}

/// Sign in, then change the password, and give back how often the
/// locator was asked for the change alone.
async fn asked_for_a_password_change(
    app: &Application,
    asked: &AtomicUsize,
) -> laravel::Result<usize> {
    user(EMAIL).await?;
    let mut browser = Browser::new(app, FIREFOX);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    let before = asked.load(Ordering::SeqCst);

    let new = "a much longer passphrase";
    browser
        .put(
            "/user/password",
            json!({ "current_password": PASSWORD, "password": new, "password_confirmation": new }),
        )
        .await
        .assert_ok();

    Ok(asked.load(Ordering::SeqCst) - before)
}

#[laravel::test(app = counting_with_password_changes_off)]
async fn it_asks_the_locator_nothing_for_a_notice_that_is_off(
    app: Application,
) -> laravel::Result<()> {
    let notifications = notification::fake();

    assert_eq!(
        asked_for_a_password_change(&app, &ASKED_WHILE_OFF).await?,
        0
    );
    assert!(
        notifications
            .sent::<SecurityNotice>()
            .iter()
            .all(|sent| sent.notification().kind != NoticeKind::PasswordChanged)
    );

    Ok(())
}

#[laravel::test(app = counting_with_password_changes_on)]
async fn it_asks_the_locator_once_for_a_notice_that_is_on(app: Application) -> laravel::Result<()> {
    let notifications = notification::fake();

    assert_eq!(asked_for_a_password_change(&app, &ASKED_WHILE_ON).await?, 1);
    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        sent.notification().kind == NoticeKind::PasswordChanged
            && sent.notification().place().as_deref() == Some("United Kingdom")
    });

    Ok(())
}
