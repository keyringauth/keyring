//! Times in the tables, as the PHP package stores them: `Y-m-d H:i:s`, in
//! UTC with no fraction or offset, so either implementation reads and
//! compares what the other wrote. On SQLite, where times are text, that's
//! the text itself.

mod support;

use laravel::Application;
use laravel::db;
use laravel::testing::prelude::*;

use self::support::database::{self, Driver};
use self::support::{Browser, MORPH_CLASS, PASSWORD, code, totp, user};

const EMAIL: &str = "taylor@example.test";

/// A cap of one failure in a row, so a wrong password marks the count.
fn capped() -> Application {
    let app = support::configure(|keyring| {
        keyring.limits.per_account = 100;
        keyring.limits.consecutive = Some(1);
    })
    .create();
    app.freeze_second();
    app
}

/// The times in each row, as text, as the table holds them: every column
/// the query names, `a` to `d`, that has one.
fn times(rows: &[db::AnyRow]) -> laravel::Result<Vec<String>> {
    let mut times = Vec::new();

    for row in rows {
        for column in ["a", "b", "c", "d"] {
            if let Ok(Some(time)) = row.try_get::<Option<String>>(column) {
                times.push(time);
            }
        }
    }

    assert!(!times.is_empty(), "the table has times");

    Ok(times)
}

fn assert_as_php_stores(times: &[String]) {
    for time in times {
        let bytes = time.as_bytes();
        let shaped = time.len() == 19
            && bytes.iter().enumerate().all(|(at, byte)| match at {
                4 | 7 => *byte == b'-',
                10 => *byte == b' ',
                13 | 16 => *byte == b':',
                _ => byte.is_ascii_digit(),
            });

        assert!(shaped, "{time} isn't stored as Y-m-d H:i:s");
    }
}

#[laravel::test(app = capped)]
async fn every_time_keyring_writes_is_stored_as_the_php_package_stores_it(
    app: Application,
) -> laravel::Result<()> {
    // MySQL has no TEXT to cast to, and stores its own type there anyway.
    if database::driver() == Driver::MySql {
        return Ok(());
    }

    let id = user(EMAIL).await?;
    totp(id, MORPH_CLASS).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // A failure in a row, which the cap of one marks.
    browser.sign_in(EMAIL, "wrong").await.assert_unprocessable();
    let counts = db::query!(
        "SELECT CAST(locked_at AS TEXT) AS a, CAST(created_at AS TEXT) AS b,
            CAST(updated_at AS TEXT) AS c
        FROM keyring_failure_counts"
    )
    .select()
    .await?;
    let counted = times(&counts)?;
    assert_eq!(counted.len(), 3, "a locked count: {counted:?}");
    assert_as_php_stores(&counted);
    laravel_keyring::clear_account(&support::User {
        id,
        email: EMAIL.into(),
        password: None,
        remember_token: None,
    })
    .await?;

    browser.sign_in(EMAIL, PASSWORD).await.assert_status(202);
    browser
        .post("/login/challenge/totp", json!({ "code": code(0) }))
        .await
        .assert_ok();

    let devices = db::query!(
        "SELECT CAST(first_seen_at AS TEXT) AS a, CAST(last_seen_at AS TEXT) AS b,
            CAST(created_at AS TEXT) AS c, CAST(updated_at AS TEXT) AS d
        FROM keyring_devices"
    )
    .select()
    .await?;
    assert_as_php_stores(&times(&devices)?);

    let used = db::query!(
        "SELECT CAST(last_used_at AS TEXT) AS a, CAST(updated_at AS TEXT) AS b
        FROM keyring_authenticators WHERE last_used_at IS NOT NULL"
    )
    .select()
    .await?;
    assert_as_php_stores(&times(&used)?);

    let logged = db::query!(
        "SELECT CAST(created_at AS TEXT) AS a, CAST(seen_at AS TEXT) AS b FROM keyring_events"
    )
    .select()
    .await?;
    assert_as_php_stores(&times(&logged)?);

    Ok(())
}
