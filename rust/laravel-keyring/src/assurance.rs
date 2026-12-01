//! What the signed-in user has proved during this session, and when, as the
//! PHP package's `SessionAssurance` keeps it: one entry per authenticator
//! (or factor, for one with no row of its own, like the password), the
//! latest proof of each. A fresh verification goes by when each was proved.
//!
//! Each level lapses on its own clock (`sessions.levels`): it only counts
//! what was proved within its `absolute`, and going unused past its `idle`
//! lapses it until the user proves every factor for it again. With
//! `sessions.end_on_lapse`, a session ends once the level it signed in at
//! has lapsed.

use laravel::db;
use laravel::session::Session;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::config::KeyringConfig;
use crate::login::{Category, Factor, Proof, Requirement, assurance, unix_now};

/// Where the proofs are kept: the PHP package's `SessionAssurance::KEY`.
pub(crate) const KEY: &str = "keyring.verified";

/// When the session was last active: `SessionAssurance::ACTIVE`.
const ACTIVE: &str = "keyring.active_at";

/// When inactivity last lapsed each level, by the level's number:
/// `SessionAssurance::LAPSED`.
const LAPSED: &str = "keyring.lapsed_at";

/// The level the session signed in at: `SessionAssurance::SIGNED_IN`.
const SIGNED_IN: &str = "keyring.signed_in_level";

/// Laravel's own `password.confirm` marker, which a confirm moves on, as
/// the PHP package's does.
const PASSWORD_CONFIRMED_AT: &str = "auth.password_confirmed_at";

/// One proof, as the PHP package's `Verification::toArray()` writes it.
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Verification {
    factor: String,
    authenticator: Option<String>,
    categories: Vec<String>,
    #[serde(default)]
    phishing_resistant: bool,
    #[serde(default)]
    at: i64,
    #[serde(default)]
    device_bound: bool,
    #[serde(default)]
    attested: bool,
}

impl Verification {
    fn of(proof: &Proof) -> Self {
        Self {
            factor: proof.factor.key().to_owned(),
            authenticator: proof.authenticator.clone(),
            categories: proof
                .categories()
                .iter()
                .map(|category| category.key().to_owned())
                .collect(),
            phishing_resistant: proof.phishing_resistant,
            at: proof.at,
            device_bound: proof.device_bound,
            attested: proof.attested,
        }
    }

    fn proof(&self) -> Proof {
        let factor = Factor::from_key(&self.factor);

        Proof {
            user_verified: factor.is_key()
                && self
                    .categories
                    .iter()
                    .any(|category| category == Category::Inherence.key()),
            authenticator: self.authenticator.clone(),
            at: self.at,
            phishing_resistant: self.phishing_resistant,
            device_bound: self.device_bound,
            attested: self.attested,
            ..Proof::new(factor)
        }
    }
}

/// Replace what's recorded, for a brand new sign in.
pub(crate) fn reset(session: &Session, proved: &[Proof]) {
    flush(session);
    record(session, proved);
    session.put(SIGNED_IN, assurance(proved));
}

/// Add proofs, keeping the latest for each authenticator.
pub(crate) fn record(session: &Session, proved: &[Proof]) {
    let mut stored = session.get::<Map<String, Value>>(KEY).unwrap_or_default();

    for proof in proved {
        let key = proof
            .authenticator
            .clone()
            .unwrap_or_else(|| proof.factor.key().to_owned());

        if let Ok(value) = serde_json::to_value(Verification::of(proof)) {
            stored.insert(key, value);
        }
    }

    session.put(KEY, stored);
    session.put(ACTIVE, unix_now());
}

/// Record a confirm, and move Laravel's `password.confirm` marker on to when
/// the user last proved what the confirm added: what it built on was proved
/// before, and confirms nothing.
pub(crate) fn confirm(session: &Session, proved: &[Proof], added: &[Proof]) {
    record(session, proved);

    let proved_at = added.iter().map(|proof| proof.at).max().unwrap_or(0);

    if proved_at > session.get::<i64>(PASSWORD_CONFIRMED_AT).unwrap_or(0) {
        session.put(PASSWORD_CONFIRMED_AT, proved_at);
    }
}

/// Forget everything proved this session.
pub(crate) fn flush(session: &Session) {
    for key in [
        KEY,
        LAPSED,
        SIGNED_IN,
        crate::login::Purpose::Confirm.key(),
        PASSWORD_CONFIRMED_AT,
    ] {
        session.forget(key);
    }
}

/// Note a request, lapsing any level whose idle limit passed since the last
/// one, as the PHP package's `SessionAssurance::touch()`. A lapsed level
/// takes the ones above it along: what was proved before now stops counting
/// toward them, so one factor proved afterwards can't bring back a level
/// that needs two.
pub(crate) fn touch(session: &Session, config: &KeyringConfig) {
    let now = unix_now();

    if let Some(active) = session.get::<i64>(ACTIVE)
        && let Some(lapsed) = (1..=3).find(|level| now - active > config.sessions.idle_for(*level))
    {
        let mut at = session
            .get::<Map<String, Value>>(LAPSED)
            .unwrap_or_default();

        for level in lapsed..=3 {
            at.insert(level.to_string(), Value::from(now));
        }

        session.put(LAPSED, at);
    }

    session.put(ACTIVE, now);
}

/// Whether the session ends once the level it signed in at lapses, as the
/// PHP package's `SessionAssurance::endsOnLapse()`: `sessions.end_on_lapse`
/// is on and the session signed in at a level. One Keyring didn't sign in
/// itself, at no level, never does.
pub(crate) fn ends_on_lapse(session: &Session, config: &KeyringConfig) -> bool {
    config.sessions.end_on_lapse && session.get::<u8>(SIGNED_IN).unwrap_or(0) > 0
}

/// Why the level the session signed in at no longer holds, when it doesn't
/// and `sessions.end_on_lapse` is on, as the PHP package's
/// `SessionAssurance::lapse()`: `idle` past its idle limit, `expired` past
/// its overall one. Proving every factor for the level again in time starts
/// both over. A session Keyring didn't sign in itself never lapses.
pub(crate) fn lapse(session: &Session, config: &KeyringConfig) -> Option<&'static str> {
    let level = session.get::<u8>(SIGNED_IN).unwrap_or(0);

    if !ends_on_lapse(session, config) {
        return None;
    }

    let from = counts_from(session, config, level);
    let counting: Vec<Proof> = recorded(session)
        .into_iter()
        .filter(|proof| proof.at >= from)
        .collect();

    if Requirement::for_level(level).is_met_by(&counting) {
        return None;
    }

    Some(if from > unix_now() - config.sessions.absolute_for(level) {
        "idle"
    } else {
        "expired"
    })
}

/// The moment a proof must be no older than to count toward a level: its
/// overall limit ago, or when inactivity last lapsed it.
fn counts_from(session: &Session, config: &KeyringConfig, level: u8) -> i64 {
    let lapsed = session
        .get::<Map<String, Value>>(LAPSED)
        .and_then(|lapsed| lapsed.get(&level.to_string())?.as_i64())
        .unwrap_or(0);

    (unix_now() - config.sessions.absolute_for(level)).max(lapsed)
}

/// Everything recorded, whether or not its authenticator is still there.
fn recorded(session: &Session) -> Vec<Proof> {
    session
        .get::<Map<String, Value>>(KEY)
        .unwrap_or_default()
        .into_values()
        .filter_map(|value| serde_json::from_value::<Verification>(value).ok())
        .map(|verification| verification.proof())
        .collect()
}

/// What still counts: an authenticator taken off the account since, say a
/// stolen key the owner removed, stops counting in every session it was
/// used in.
pub(crate) async fn all(session: &Session) -> laravel::Result<Vec<Proof>> {
    let proved = recorded(session);
    let ids: Vec<&str> = proved
        .iter()
        .filter_map(|proof| proof.authenticator.as_deref())
        .collect();

    if ids.is_empty() {
        return Ok(proved);
    }

    let kept: Vec<String> =
        db::query!("SELECT id FROM keyring_authenticators WHERE id IN ({...ids})")
            .select()
            .await?
            .iter()
            .map(|row| row.try_get::<String>("id"))
            .collect::<Result<_, _>>()?;

    Ok(proved
        .into_iter()
        .filter(|proof| {
            proof
                .authenticator
                .as_ref()
                .is_none_or(|id| kept.contains(id))
        })
        .collect())
}

/// The highest level the session holds now, as the PHP package's
/// `SessionAssurance::level()`: each level from what still counts toward it
/// on its own clock.
pub(crate) async fn level(session: &Session, config: &KeyringConfig) -> laravel::Result<u8> {
    let all = all(session).await?;

    Ok([3, 2, 1]
        .into_iter()
        .find(|level| {
            let from = counts_from(session, config, *level);
            let counting: Vec<Proof> = all
                .iter()
                .filter(|proof| proof.at >= from)
                .cloned()
                .collect();

            Requirement::for_level(*level).is_met_by(&counting)
        })
        .unwrap_or(0))
}

/// What the user proved at or after `since`, in seconds: what a fresh
/// verification asks.
pub(crate) async fn proved_since(session: &Session, since: i64) -> laravel::Result<Vec<Proof>> {
    Ok(all(session)
        .await?
        .into_iter()
        .filter(|proof| proof.at >= since)
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_proof_is_kept_as_the_php_package_writes_a_verification() {
        let proof = Proof {
            user_verified: true,
            at: 1_700_000_000,
            ..Proof::by(Factor::Passkey, "key")
        };
        let kept = serde_json::to_value(Verification::of(&proof)).unwrap();

        assert_eq!(
            kept,
            serde_json::json!({
                "factor": "passkey",
                "authenticator": "key",
                "categories": ["possession", "inherence"],
                "phishing_resistant": true,
                "at": 1_700_000_000,
                "device_bound": false,
                "attested": false,
            })
        );
        assert_eq!(
            serde_json::from_value::<Verification>(kept)
                .unwrap()
                .proof(),
            proof
        );
    }
}
