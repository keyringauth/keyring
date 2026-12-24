//! The time in a security email's "When" line, as the PHP package's
//! `SecurityNoticeTimesTest` has it: the moment in the timezone the notice
//! was made in, UTC, or one the application picks for each user, written as
//! the PHP package's `whenFor()` writes it in English. Laravel for Rust has
//! no locale, so the line is always English.

use crate::support;

use laravel::Application;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel::time::Timestamp;
use laravel::time::tz::TimeZone;
use laravel_keyring::notifications::{NoticeKind, SecurityNotice, UnknownTimezone};

use self::support::{Browser, PASSWORD, User, user};

const EMAIL: &str = "taylor@example.test";
const NEW_PASSWORD: &str = "saffron kettle orbit meadow";

/// The moment the PHP package's test uses.
fn the_moment() -> Timestamp {
    "2026-12-03T19:41:00Z".parse().unwrap()
}

/// An application whose users change their password at the moment, with
/// `timezone_using` answering `timezone` for every user when it's given.
fn changing_passwords(timezone: Option<&'static str>) -> Application {
    let app = support::configure_with(
        |keyring| keyring.features.update_passwords = true,
        move |provider| match timezone {
            Some(timezone) => provider.timezone_using(move |_: &User| Some(timezone.to_owned())),
            None => provider,
        },
    )
    .create();
    app.travel_to(the_moment());
    app
}

fn in_utc() -> Application {
    changing_passwords(None)
}

fn in_new_york() -> Application {
    changing_passwords(Some("America/New_York"))
}

fn in_no_timezone() -> Application {
    changing_passwords(Some("Mars/Olympus_Mons"))
}

fn in_an_empty_column() -> Application {
    changing_passwords(Some(""))
}

fn in_spaces() -> Application {
    changing_passwords(Some("  "))
}

/// Change the user's password, and check the notice it sends: its time as
/// the email shows it, in the email's text too, and the answer with `check`.
async fn assert_password_change_shows(
    app: &Application,
    shown: &str,
    check: impl FnOnce(&TestResponse),
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let notifications = laravel::notification::fake();
    let mut browser = Browser::new(app, "Browser 1");
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();

    let answer = browser
        .put(
            "/user/password",
            json!({ "current_password": PASSWORD, "password": NEW_PASSWORD, "password_confirmation": NEW_PASSWORD }),
        )
        .await;
    answer.assert_ok();
    check(answer);

    notifications.assert_sent_where::<SecurityNotice>(|sent| {
        let notice = sent.notification();

        notice.kind == NoticeKind::PasswordChanged
            && notice.at == the_moment()
            && notice.when == "Thu, Dec 3, 2026 7:41 PM"
            && notice.when_shown() == shown
            && sent
                .mail()
                .and_then(|email| email.text())
                .is_some_and(|text| text.contains(&format!("When: {shown}")))
    });

    Ok(())
}

#[test]
fn the_time_is_shown_as_it_always_was_in_utc() {
    let notice = notice_at(the_moment(), TimeZone::UTC);

    assert_eq!(notice.when_shown(), "Thu, Dec 3, 2026 7:41 PM");
    assert_eq!(notice.when_shown(), notice.when);
}

#[test]
fn the_time_is_written_as_carbons_llll_in_english() {
    // What the PHP package's whenFor() gives for an "en" app, Carbon's
    // isoFormat('llll'), for the same moment in each timezone.
    for (at, timezone, shown) in [
        ("2026-12-03T19:41:00Z", "UTC", "Thu, Dec 3, 2026 7:41 PM"),
        (
            "2026-12-03T19:41:00Z",
            "Europe/Amsterdam",
            "Thu, Dec 3, 2026 8:41 PM",
        ),
        (
            "2026-12-03T19:41:00Z",
            "America/New_York",
            "Thu, Dec 3, 2026 2:41 PM",
        ),
        (
            "2026-12-03T19:41:00Z",
            "Asia/Kolkata",
            "Fri, Dec 4, 2026 1:11 AM",
        ),
        (
            "2026-12-03T19:41:00Z",
            "Pacific/Chatham",
            "Fri, Dec 4, 2026 9:26 AM",
        ),
        ("2026-01-05T00:05:00Z", "UTC", "Mon, Jan 5, 2026 12:05 AM"),
        ("2026-07-15T12:00:00Z", "UTC", "Wed, Jul 15, 2026 12:00 PM"),
    ] {
        let notice = notice_at(at.parse().unwrap(), TimeZone::get(timezone).unwrap());

        assert_eq!(notice.when_shown(), shown, "{at} in {timezone}");
    }
}

fn notice_at(at: Timestamp, timezone: TimeZone) -> SecurityNotice {
    SecurityNotice {
        kind: NoticeKind::PasswordChanged,
        when: "Thu, Dec 3, 2026 7:41 PM".into(),
        at,
        timezone,
        device: None,
        ip: None,
        name: None,
        remaining: None,
        reasons: None,
        url: None,
        contact: None,
        location: None,
        greeting: None,
    }
}

#[laravel::test(app = in_utc)]
async fn the_emails_keyring_sends_show_the_moment_of_the_event(
    app: Application,
) -> laravel::Result<()> {
    assert_password_change_shows(&app, "Thu, Dec 3, 2026 7:41 PM", |answer| {
        answer.assert_nothing_reported();
    })
    .await
}

#[laravel::test(app = in_new_york)]
async fn each_user_sees_the_time_in_the_timezone_the_application_gives_them(
    app: Application,
) -> laravel::Result<()> {
    // Asked as the notice is queued, so the queued email already has it,
    // whatever the worker's timezone.
    assert_password_change_shows(&app, "Thu, Dec 3, 2026 2:41 PM", |_| {}).await
}

#[laravel::test(app = in_no_timezone)]
async fn a_timezone_that_isnt_one_is_reported_and_the_email_still_goes_in_utc(
    app: Application,
) -> laravel::Result<()> {
    assert_password_change_shows(&app, "Thu, Dec 3, 2026 7:41 PM", |answer| {
        answer.assert_reported::<UnknownTimezone>();
    })
    .await
}

#[laravel::test(app = in_an_empty_column)]
async fn an_empty_timezone_such_as_an_empty_column_is_none(
    app: Application,
) -> laravel::Result<()> {
    assert_password_change_shows(&app, "Thu, Dec 3, 2026 7:41 PM", |answer| {
        answer.assert_nothing_reported();
    })
    .await
}

#[laravel::test(app = in_spaces)]
async fn a_timezone_of_spaces_is_none(app: Application) -> laravel::Result<()> {
    assert_password_change_shows(&app, "Thu, Dec 3, 2026 7:41 PM", |answer| {
        answer.assert_nothing_reported();
    })
    .await
}
