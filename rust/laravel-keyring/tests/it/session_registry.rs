//! The session registry's drivers, `sessions.driver`: the database one on a
//! table of the application's own, the cache one, and one the application
//! registered with `sessions.extend()`. What a browser sees is the same on
//! each: signing in, the sessions list, ending one session or every other,
//! "remember me", the session limit, and everyone signed out at once, each
//! ending announced.

use crate::support;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use laravel::Application;
use laravel::db;
use laravel::event;
use laravel::testing::TestResponse;
use laravel::testing::prelude::*;
use laravel_keyring::events::{EveryoneSignedOut, RegisteredSessionEnded};
use laravel_keyring::registry::{
    PartialRevocation, SessionChanges, SessionEndReason, SessionOwner, SessionRecord,
    SessionRegistry,
};
use laravel_keyring::{KeyringConfig, Sessions};
use serde_json::Value;

use self::support::{Browser, PASSWORD, User, Users, user};

const EMAIL: &str = "taylor@example.test";

/// A registry of the application's own: every record in memory, shared by
/// every clone, so the test can look inside.
#[derive(Debug, Clone, Default)]
struct MemorySessions(Arc<Mutex<Memory>>);

#[derive(Debug, Default)]
struct Memory {
    records: HashMap<String, SessionRecord>,
    everyone: Option<i64>,
    /// Hand back what it ends without saying when, as a driver might that
    /// keeps no end time.
    forgets_when: bool,
}

impl MemorySessions {
    /// One that hands back what it ends without `revoked_at`.
    fn forgetful() -> Self {
        let sessions = Self::default();
        sessions.with(|memory| memory.forgets_when = true);
        sessions
    }

    fn with<T>(&self, work: impl FnOnce(&mut Memory) -> T) -> T {
        work(&mut self.0.lock().unwrap_or_else(PoisonError::into_inner))
    }
}

impl Memory {
    fn found(&self, id: &str) -> Option<SessionRecord> {
        let mut record = self.records.get(id)?.clone();

        if record.revoked_at.is_none() {
            record.revoked_at = self
                .everyone
                .filter(|everyone| record.authenticated_at <= *everyone);
        }

        Some(record)
    }

    fn revoke(&mut self, id: &str, now: i64) -> Option<SessionRecord> {
        let found = self.found(id)?;

        if found.revoked_at.is_some() {
            return None;
        }

        let record = self.records.get_mut(id)?;
        record.revoked_at = Some(now);

        let mut handed = record.clone();

        if self.forgets_when {
            handed.revoked_at = None;
        }

        Some(handed)
    }

    fn revoke_where(
        &mut self,
        owner: &SessionOwner,
        now: i64,
        revoking: impl Fn(&SessionRecord) -> bool,
    ) -> Vec<SessionRecord> {
        let ids: Vec<String> = self
            .records
            .keys()
            .filter_map(|id| self.found(id))
            .filter(|record| record.is_of(owner) && record.is_active(now) && revoking(record))
            .map(|record| record.id)
            .collect();

        ids.iter().filter_map(|id| self.revoke(id, now)).collect()
    }
}

impl SessionRegistry for MemorySessions {
    async fn save(&self, session: &SessionRecord) -> laravel::Result<()> {
        self.with(|memory| {
            let mut saved = session.clone();

            if let Some(stored) = memory.records.get(&session.id) {
                saved.revoked_at = saved.revoked_at.or(stored.revoked_at);
                saved.replaced_by = saved.replaced_by.take().or(stored.replaced_by.clone());
                saved.replaced_at = saved.replaced_at.or(stored.replaced_at);
            }

            memory.records.insert(saved.id.clone(), saved);
        });

        Ok(())
    }

    async fn find(&self, id: &str) -> laravel::Result<Option<SessionRecord>> {
        Ok(self.with(|memory| memory.found(id)))
    }

    async fn for_user(
        &self,
        owner: &SessionOwner,
        now: i64,
    ) -> laravel::Result<Vec<SessionRecord>> {
        let mut found: Vec<SessionRecord> = self.with(|memory| {
            memory
                .records
                .keys()
                .filter_map(|id| memory.found(id))
                .filter(|record| record.is_of(owner) && record.is_active(now))
                .collect()
        });
        found.sort_by_key(|record| std::cmp::Reverse(record.last_activity_at));

        Ok(found)
    }

    async fn update(&self, id: &str, changes: &SessionChanges) -> laravel::Result<()> {
        self.with(|memory| {
            if let Some(record) = memory.records.get_mut(id) {
                changes.apply(record);
            }
        });

        Ok(())
    }

    async fn revoke(
        &self,
        id: &str,
        _reason: SessionEndReason,
        now: i64,
    ) -> laravel::Result<Option<SessionRecord>> {
        Ok(self.with(|memory| memory.revoke(id, now)))
    }

    async fn replace(
        &self,
        id: &str,
        successor: &SessionRecord,
        revoke: bool,
        now: i64,
    ) -> laravel::Result<bool> {
        Ok(self.with(|memory| {
            let open = memory
                .found(id)
                .is_some_and(|record| record.revoked_at.is_none() && record.replaced_by.is_none());

            if !open {
                return false;
            }

            if let Some(record) = memory.records.get_mut(id) {
                record.replaced_by = Some(successor.id.clone());
                record.replaced_at = Some(now);

                if revoke {
                    record.revoked_at = Some(now);
                }
            }

            memory
                .records
                .insert(successor.id.clone(), successor.clone());

            true
        }))
    }

    async fn revoke_all(
        &self,
        owner: &SessionOwner,
        except: Option<&str>,
        _reason: SessionEndReason,
        now: i64,
    ) -> Result<Vec<SessionRecord>, PartialRevocation> {
        Ok(self.with(|memory| {
            memory.revoke_where(owner, now, |record| Some(record.id.as_str()) != except)
        }))
    }

    async fn revoke_device(
        &self,
        owner: &SessionOwner,
        device_id: &str,
        _reason: SessionEndReason,
        now: i64,
    ) -> Result<Vec<SessionRecord>, PartialRevocation> {
        Ok(self.with(|memory| {
            memory.revoke_where(owner, now, |record| {
                record.device_id.as_deref() == Some(device_id)
            })
        }))
    }

    async fn revoke_everyone(&self, now: i64) -> laravel::Result<()> {
        self.with(|memory| memory.everyone = Some(now));

        Ok(())
    }

    async fn prune(&self, now: i64) -> laravel::Result<u64> {
        Ok(self.with(|memory| {
            let before = memory.records.len();
            memory.records.retain(|_, record| {
                record.expires_at > now
                    && (record.revoked_at.is_none() || record.replaced_by.is_some())
            });

            u64::try_from(before - memory.records.len()).unwrap_or(u64::MAX)
        }))
    }
}

/// The application with these sessions settings, a route that signs
/// everyone out, and the clock held still.
fn configured(sessions: impl FnOnce(&mut KeyringConfig) + 'static) -> Application {
    configured_with(sessions, Vec::new())
}

/// [`configured`], with these environment variables set too.
fn configured_with(
    sessions: impl FnOnce(&mut KeyringConfig) + 'static,
    envs: Vec<(&'static str, &'static str)>,
) -> Application {
    let app = support::configure(sessions)
        .with_envs(envs)
        .with_routing(|routing, _| {
            routing.web(|route| {
                route.post("/everyone/sign-out", everyone);
            });
        })
        .create();
    app.freeze_second();
    app
}

async fn everyone() -> laravel::Result<laravel::http::StatusCode> {
    Sessions::<Users>::sign_out_everyone().await?;

    Ok(laravel::http::StatusCode::NO_CONTENT)
}

fn cache() -> Application {
    configured(|keyring| keyring.sessions.driver = "cache".to_owned())
}

/// The session kept in its cookie, so regenerating it destroys nothing a
/// copy holds: only the registry can tell the copy has moved on.
const COOKIE_SESSIONS: (&str, &str) = ("SESSION_DRIVER", "cookie");

fn cache_on_cookies() -> Application {
    configured_with(
        |keyring| keyring.sessions.driver = "cache".to_owned(),
        vec![COOKIE_SESSIONS],
    )
}

fn cache_with_a_limit() -> Application {
    configured(|keyring| {
        keyring.sessions.driver = "cache".to_owned();
        keyring.sessions.max = Some(2);
    })
}

/// The application's own driver, which the test reads through the one in
/// the configuration: each application gets its own memory.
fn own() -> Application {
    configured(|keyring| {
        keyring.sessions.extend("memory", MemorySessions::default());
        keyring.sessions.driver = "memory".to_owned();
    })
}

fn own_on_cookies() -> Application {
    configured_with(
        |keyring| {
            keyring.sessions.extend("memory", MemorySessions::default());
            keyring.sessions.driver = "memory".to_owned();
        },
        vec![COOKIE_SESSIONS],
    )
}

fn own_with_a_limit() -> Application {
    configured(|keyring| {
        keyring.sessions.extend("memory", MemorySessions::default());
        keyring.sessions.driver = "memory".to_owned();
        keyring.sessions.max = Some(2);
    })
}

/// The database driver on a table of the application's own. On MySQL, for
/// users in a table that isn't there, so nothing takes the row lock on the
/// user: the `CREATE TABLE` that makes the sessions table commits the
/// test's transaction, and the row lock's can't open inside what's left.
fn own_table() -> Application {
    configured(|keyring| {
        keyring.sessions.table = "app_sessions".to_owned();
        if support::database::driver() == support::database::Driver::MySql {
            keyring.session_user_type = "app:app_users".to_owned();
        }
    })
}

/// A copy of `keyring_sessions`'s columns under another name.
async fn create_own_table() -> laravel::Result<()> {
    db::query!("CREATE TABLE app_sessions AS SELECT * FROM keyring_sessions WHERE 1 = 0")
        .update()
        .await?;

    Ok(())
}

async fn rows(table: &str) -> laravel::Result<i64> {
    let count = match table {
        "keyring_sessions" => db::query!("SELECT COUNT(*) FROM keyring_sessions"),
        _ => db::query!("SELECT COUNT(*) FROM app_sessions"),
    }
    .scalar::<i64>()
    .await?;

    Ok(count.unwrap_or(0))
}

/// A browser signed in with the password, with a user agent of its own.
async fn signed_in<'a>(app: &'a Application, name: &str) -> Browser<'a> {
    let mut browser = Browser::new(app, name);
    browser.sign_in(EMAIL, PASSWORD).await.assert_ok();
    browser
}

fn listed(answer: &TestResponse) -> Vec<Value> {
    answer.json()["sessions"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

/// The browser's own session in the list, by its handle.
async fn own_handle(browser: &mut Browser<'_>) -> String {
    listed(browser.get("/user/sessions").await)
        .into_iter()
        .find(|session| session["current"] == true)
        .and_then(|session| session["id"].as_str().map(str::to_owned))
        .expect("the browser's own session is listed")
}

fn reasons(events: &event::EventFake) -> Vec<String> {
    let mut reasons: Vec<String> = events
        .dispatched::<RegisteredSessionEnded>()
        .iter()
        .map(|ended| ended.reason.clone())
        .collect();
    reasons.sort();
    reasons
}

/// Signing in, the list, ending one other session by its handle, and
/// signing out everywhere else, each ending announced once.
async fn lists_and_ends_sessions(app: &Application) -> laravel::Result<()> {
    let events = event::fake().only::<RegisteredSessionEnded>();
    user(EMAIL).await?;
    let mut first = signed_in(app, "Browser 1").await;
    let mut second = signed_in(app, "Browser 2").await;
    let mut third = signed_in(app, "Browser 3").await;
    let mut fourth = signed_in(app, "Browser 4").await;

    assert_eq!(listed(first.get("/user/sessions").await).len(), 4);

    let theirs = own_handle(&mut second).await;
    first
        .delete(&format!("/user/sessions/{theirs}"))
        .await
        .assert_ok()
        .assert_json_path("status", "session-revoked");
    assert!(!second.signed_in().await);
    assert_eq!(reasons(&events), ["revoked"]);

    // Ended already, so there's nothing to end again.
    first
        .delete(&format!("/user/sessions/{theirs}"))
        .await
        .assert_not_found();

    let mine = own_handle(&mut first).await;
    first
        .delete("/user/sessions")
        .await
        .assert_ok()
        .assert_json_path("status", "sessions-revoked");
    assert!(!third.signed_in().await);
    assert!(!fourth.signed_in().await);

    // This browser carries on, on a new record, under its handle.
    let left = listed(first.get("/user/sessions").await);
    assert_eq!(left.len(), 1);
    assert_eq!(left[0]["id"], mine.as_str());
    assert_eq!(
        reasons(&events),
        ["revoked", "signed_out_everywhere", "signed_out_everywhere"]
    );

    first.post("/logout", json!({})).await;
    assert!(!first.signed_in().await);
    assert_eq!(
        reasons(&events),
        [
            "logged_out",
            "revoked",
            "signed_out_everywhere",
            "signed_out_everywhere"
        ]
    );

    Ok(())
}

/// A copy of a session's cookie from before it moved to a new record is
/// signed out, and the browser that moved it carries on.
async fn a_copy_from_before_a_move_is_signed_out(app: &Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(app, "Browser 1").await;
    let copy = browser.session_cookie();

    browser.delete("/user/sessions").await.assert_ok();

    let stolen = app
        .get("/user/sessions")
        .header("accept", "application/json")
        .cookie(&laravel::config().session.cookie, &copy)
        .await;
    assert_eq!(stolen.status(), 401);

    Ok(())
}

/// "Remember me" brings a browser whose session has gone back, on a new
/// record under the same handle.
async fn remember_me_carries_the_session_on(app: &Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(app, "Browser 1");
    browser
        .post(
            "/login",
            json!({ "email": EMAIL, "password": PASSWORD, "remember": true }),
        )
        .await
        .assert_ok();
    let first = browser.cookie("remembered_session").unwrap().to_owned();
    let handle = own_handle(&mut browser).await;

    browser.drop_cookie(&laravel::config().session.cookie);
    assert!(browser.signed_in().await);

    let sessions = listed(browser.get("/user/sessions").await);
    assert_eq!(sessions.len(), 1);
    assert_eq!(sessions[0]["id"], handle.as_str());
    assert_eq!(sessions[0]["remembered"], true);
    assert_ne!(browser.cookie("remembered_session"), Some(first.as_str()));

    Ok(())
}

/// Past `sessions.max`, the session unused longest ends, for
/// `session_limit`: the first to sign in was used since the second did, so
/// the second goes.
async fn the_session_limit_ends_the_one_unused_longest(app: &Application) -> laravel::Result<()> {
    let events = event::fake().only::<RegisteredSessionEnded>();
    user(EMAIL).await?;
    let mut first = signed_in(app, "Browser 1").await;
    app.travel(Duration::from_secs(60));
    let mut second = signed_in(app, "Browser 2").await;
    app.travel(Duration::from_secs(60));
    assert!(first.signed_in().await);
    app.travel(Duration::from_secs(60));
    let mut third = signed_in(app, "Browser 3").await;

    assert_eq!(reasons(&events), ["session_limit"]);
    assert!(first.signed_in().await);
    assert!(!second.signed_in().await);
    assert!(third.signed_in().await);

    Ok(())
}

/// Signing everyone out ends every session that signed in up to then, and
/// is announced once.
async fn everyone_is_signed_out(app: &Application) -> laravel::Result<()> {
    let events = event::fake().only::<EveryoneSignedOut>();
    user(EMAIL).await?;
    user("jess@example.test").await?;
    let mut mine = signed_in(app, "Browser 1").await;
    let mut theirs = Browser::new(app, "Browser 2");
    theirs
        .sign_in("jess@example.test", PASSWORD)
        .await
        .assert_ok();

    mine.post("/everyone/sign-out", json!({}))
        .await
        .assert_no_content();

    assert!(!mine.signed_in().await);
    assert!(!theirs.signed_in().await);
    events.assert_dispatched_times::<EveryoneSignedOut>(1);

    // A sign in after it starts a session as usual.
    app.travel(Duration::from_secs(1));
    let mut again = signed_in(app, "Browser 3").await;
    assert!(again.signed_in().await);

    Ok(())
}

/// The sessions list through `Sessions`, from the application's own code.
async fn the_public_api_reads_the_driver(app: &Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut browser = signed_in(app, "Browser 1").await;
    let handle = own_handle(&mut browser).await;
    let user = User {
        id,
        email: EMAIL.to_owned(),
        password: None,
        remember_token: None,
    };

    let active = Sessions::<Users>::active(&user).await?;
    assert_eq!(active.len(), 1);
    assert_eq!(active[0].handle, handle);
    assert!(Sessions::<Users>::still_signed_in(&user, &handle).await?);

    let found = Sessions::<Users>::find(&user, &handle)
        .await?
        .expect("the session by its handle");
    assert!(Sessions::<Users>::revoke(&user, &found).await?);
    assert!(!browser.signed_in().await);

    Ok(())
}

// The cache driver.

#[laravel::test(app = cache)]
async fn the_cache_driver_lists_and_ends_sessions(app: Application) -> laravel::Result<()> {
    lists_and_ends_sessions(&app).await?;

    // Nothing went to the table.
    assert_eq!(rows("keyring_sessions").await?, 0);

    Ok(())
}

#[laravel::test(app = cache_on_cookies)]
async fn the_cache_driver_signs_out_a_copy_from_before_a_move(
    app: Application,
) -> laravel::Result<()> {
    a_copy_from_before_a_move_is_signed_out(&app).await
}

#[laravel::test(app = cache)]
async fn the_cache_driver_remembers_sessions(app: Application) -> laravel::Result<()> {
    remember_me_carries_the_session_on(&app).await
}

#[laravel::test(app = cache_with_a_limit)]
async fn the_cache_driver_keeps_to_the_session_limit(app: Application) -> laravel::Result<()> {
    the_session_limit_ends_the_one_unused_longest(&app).await
}

#[laravel::test(app = cache)]
async fn the_cache_driver_signs_everyone_out(app: Application) -> laravel::Result<()> {
    everyone_is_signed_out(&app).await
}

#[laravel::test(app = cache)]
async fn the_cache_driver_serves_the_public_api(app: Application) -> laravel::Result<()> {
    the_public_api_reads_the_driver(&app).await
}

#[laravel::test(app = cache)]
async fn the_cache_driver_has_nothing_to_sweep_or_prune(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let _browser = signed_in(&app, "Browser 1").await;

    app.command("keyring:sweep")
        .await
        .assert_successful()
        .assert_error_output_contains("has nothing to sweep");
    app.command("keyring:prune").await.assert_successful();

    Ok(())
}

/// The owner's list of records, by the PHP package's key.
async fn cached_index(owner: &SessionOwner) -> laravel::Result<HashMap<String, i64>> {
    Ok(laravel::cache::get::<HashMap<String, i64>>(&format!(
        "keyring:sessions:user:{}",
        sha1_hex(&format!("{}|{}", owner.user_type, owner.user_id))
    ))
    .await?
    .expect("the owner's list of records"))
}

/// When a record was revoked, by the PHP package's key.
async fn revoked(id: &str) -> laravel::Result<Option<i64>> {
    laravel::cache::get::<i64>(&format!("keyring:sessions:{id}:revoked")).await
}

#[laravel::test(app = cache)]
async fn the_cache_driver_keeps_the_php_packages_keys(app: Application) -> laravel::Result<()> {
    let id = user(EMAIL).await?;
    let mut first = signed_in(&app, "Browser 1").await;
    let owner = SessionOwner {
        user_type: support::session_user_type(),
        user_id: id.to_string(),
    };
    let now = laravel::now().timestamp().as_second();

    let index = cached_index(&owner).await?;
    assert_eq!(index.len(), 1);

    let firsts = index.keys().next().unwrap().clone();
    let stored = laravel::cache::get::<Value>(&format!("keyring:sessions:{firsts}"))
        .await?
        .expect("the record");
    assert_eq!(stored["user_id"], id.to_string());
    assert_eq!(stored["user_type"], owner.user_type.as_str());
    assert_eq!(stored["guard"], "web");
    assert_eq!(stored["revoked_at"], Value::Null);

    let _second = signed_in(&app, "Browser 2").await;
    let seconds = cached_index(&owner)
        .await?
        .into_keys()
        .find(|record| record != &firsts)
        .expect("the second browser's record");

    // Signing out everywhere else revokes the second browser's record, and
    // moves the first browser to a new one, each in keys of their own.
    first.delete("/user/sessions").await.assert_ok();

    assert_eq!(revoked(&seconds).await?, Some(now));
    assert_eq!(revoked(&firsts).await?, Some(now));

    let replaced = laravel::cache::get::<Value>(&format!("keyring:sessions:{firsts}:replaced"))
        .await?
        .expect("what replaced the first browser's record");
    assert_eq!(replaced["at"], now);
    let thirds = replaced["by"].as_str().expect("the new record").to_owned();
    let index = cached_index(&owner).await?;
    assert!(index.contains_key(&thirds));
    assert!(!index.contains_key(&firsts));
    assert_eq!(revoked(&thirds).await?, None);
    assert!(
        laravel::cache::get::<Value>(&format!("keyring:sessions:{thirds}"))
            .await?
            .is_some()
    );

    // Changing the owner's list of records takes their lock, so while
    // something else holds it a sign in waits for it, then gives up.
    let lock = laravel::cache::lock(
        &format!(
            "keyring:sessions:lock:{}",
            sha1_hex(&format!("{}|{}", owner.user_type, owner.user_id))
        ),
        Duration::from_secs(60),
    )?;
    assert!(lock.acquire().await?);
    let mut third = Browser::new(&app, "Browser 3");
    assert!(!third.sign_in(EMAIL, PASSWORD).await.status().is_success());
    lock.release().await?;
    third.sign_in(EMAIL, PASSWORD).await.assert_ok();

    first
        .post("/everyone/sign-out", json!({}))
        .await
        .assert_no_content();
    assert_eq!(
        laravel::cache::get::<i64>("keyring:sessions:everyone:revoked").await?,
        Some(now)
    );

    Ok(())
}

fn sha1_hex(value: &str) -> String {
    use sha1::{Digest, Sha1};

    hex::encode(Sha1::digest(value))
}

// A driver of the application's own.

#[laravel::test(app = own)]
async fn an_apps_own_driver_lists_and_ends_sessions(app: Application) -> laravel::Result<()> {
    lists_and_ends_sessions(&app).await?;

    assert_eq!(rows("keyring_sessions").await?, 0);

    Ok(())
}

#[laravel::test(app = own_on_cookies)]
async fn an_apps_own_driver_signs_out_a_copy_from_before_a_move(
    app: Application,
) -> laravel::Result<()> {
    a_copy_from_before_a_move_is_signed_out(&app).await
}

#[laravel::test(app = own)]
async fn an_apps_own_driver_remembers_sessions(app: Application) -> laravel::Result<()> {
    remember_me_carries_the_session_on(&app).await
}

#[laravel::test(app = own_with_a_limit)]
async fn an_apps_own_driver_keeps_to_the_session_limit(app: Application) -> laravel::Result<()> {
    the_session_limit_ends_the_one_unused_longest(&app).await
}

#[laravel::test(app = own)]
async fn an_apps_own_driver_signs_everyone_out(app: Application) -> laravel::Result<()> {
    everyone_is_signed_out(&app).await
}

#[laravel::test(app = own)]
async fn an_apps_own_driver_serves_the_public_api(app: Application) -> laravel::Result<()> {
    the_public_api_reads_the_driver(&app).await
}

fn own_that_forgets_when() -> Application {
    configured(|keyring| {
        keyring
            .sessions
            .extend("memory", MemorySessions::forgetful());
        keyring.sessions.driver = "memory".to_owned();
    })
}

/// A record the driver hands back as ended is announced even when it
/// doesn't say when it ended: as ending now, as the PHP package's
/// `revokedAt ?? now()`.
#[laravel::test(app = own_that_forgets_when)]
async fn an_apps_own_driver_that_keeps_no_end_time_is_still_announced(
    app: Application,
) -> laravel::Result<()> {
    let events = event::fake().only::<RegisteredSessionEnded>();
    user(EMAIL).await?;
    let mut first = signed_in(&app, "Browser 1").await;
    let mut second = signed_in(&app, "Browser 2").await;
    let theirs = own_handle(&mut second).await;

    app.travel(Duration::from_secs(30));
    first
        .delete(&format!("/user/sessions/{theirs}"))
        .await
        .assert_ok();
    assert!(!second.signed_in().await);

    let ended = events.dispatched::<RegisteredSessionEnded>();
    assert_eq!(ended.len(), 1);
    assert_eq!(ended[0].handle, theirs);
    assert_eq!(ended[0].reason, "revoked");
    assert_eq!(ended[0].ended_at, laravel::now().timestamp().as_second());

    Ok(())
}

fn own_named_database() -> Application {
    configured(|keyring| {
        keyring
            .sessions
            .extend("database", MemorySessions::default());
    })
}

#[laravel::test(app = own_named_database)]
async fn an_apps_driver_under_a_keyring_drivers_name_takes_its_place(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = signed_in(&app, "Browser 1").await;

    assert!(browser.signed_in().await);
    assert_eq!(rows("keyring_sessions").await?, 0);

    Ok(())
}

fn unknown_driver() -> Application {
    configured(|keyring| keyring.sessions.driver = "nowhere".to_owned())
}

#[laravel::test(app = unknown_driver)]
async fn a_driver_nobody_registered_fails_the_sign_in(app: Application) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    assert!(
        browser
            .sign_in(EMAIL, PASSWORD)
            .await
            .status()
            .is_server_error()
    );

    Ok(())
}

// The database driver, on a table of the application's own.

#[laravel::test(app = own_table)]
async fn the_database_driver_uses_the_configured_table(app: Application) -> laravel::Result<()> {
    create_own_table().await?;
    lists_and_ends_sessions(&app).await?;

    assert_eq!(rows("keyring_sessions").await?, 0);
    assert_eq!(rows("app_sessions").await?, 5);

    let ended =
        db::query!("SELECT COUNT(*) FROM app_sessions WHERE end_reason = 'signed_out_everywhere'")
            .scalar::<i64>()
            .await?;
    assert_eq!(ended, Some(2));

    Ok(())
}

#[laravel::test(app = own_table)]
async fn the_database_driver_sweeps_the_configured_table(app: Application) -> laravel::Result<()> {
    create_own_table().await?;
    user(EMAIL).await?;
    let _browser = signed_in(&app, "Browser 1").await;

    app.travel(Duration::from_secs(3 * 60 * 60));
    app.command("keyring:sweep")
        .await
        .assert_successful()
        .assert_error_output_contains("Ended 1 timed-out sessions");

    let reason = db::query!("SELECT end_reason FROM app_sessions")
        .scalar::<String>()
        .await?;
    assert_eq!(reason.as_deref(), Some("idle"));

    Ok(())
}

fn missing_connection() -> Application {
    configured(|keyring| keyring.sessions.connection = Some("nowhere".to_owned()))
}

#[laravel::test(app = missing_connection)]
async fn the_database_driver_uses_the_configured_connection(
    app: Application,
) -> laravel::Result<()> {
    user(EMAIL).await?;
    let mut browser = Browser::new(&app, "Browser 1");

    // There's no such connection, so nothing can be recorded, and the sign
    // in fails rather than leave a session nobody can list.
    assert!(
        browser
            .sign_in(EMAIL, PASSWORD)
            .await
            .status()
            .is_server_error()
    );
    assert_eq!(rows("keyring_sessions").await?, 0);

    Ok(())
}
