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

use std::sync::{Mutex, PoisonError};

use laravel::db;
use laravel::session::Session;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::account::Account;
use crate::config::KeyringConfig;
use crate::login::{Categories, Category, Factor, Proof, Requirement, assurance, unix_now};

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

/// What an impersonator's session keeps aside while they impersonate
/// someone, as the PHP package's `Impersonation::PROVED`: what it proved,
/// and the clocks its levels lapse by.
pub(crate) const PARKED: [&str; 4] = [KEY, ACTIVE, LAPSED, SIGNED_IN];

/// Where what a session proved is kept: the session itself, or what an
/// impersonator's session parked ([`Scratch`]), read by the same rules.
pub(crate) trait Store {
    fn read(&self, key: &str) -> Option<Value>;
    fn write(&self, key: &str, value: Value);

    fn get<T: DeserializeOwned>(&self, key: &str) -> Option<T>
    where
        Self: Sized,
    {
        self.read(key)
            .and_then(|value| serde_json::from_value(value).ok())
    }

    fn put(&self, key: &str, value: impl Serialize)
    where
        Self: Sized,
    {
        if let Ok(value) = serde_json::to_value(value) {
            self.write(key, value);
        }
    }
}

impl Store for Session {
    fn read(&self, key: &str) -> Option<Value> {
        Session::get::<Value>(self, key).filter(|value| !value.is_null())
    }

    fn write(&self, key: &str, value: Value) {
        Session::put(self, key, value);
    }
}

/// What an impersonator's session parked, as a store of its own to read
/// and note requests on by the rules their own session goes by, as the PHP
/// package's `parkedSession()`.
#[derive(Debug, Default)]
pub(crate) struct Scratch(Mutex<Map<String, Value>>);

impl Scratch {
    pub(crate) fn of(parked: Map<String, Value>) -> Self {
        Self(Mutex::new(parked))
    }

    pub(crate) fn into_parked(self) -> Map<String, Value> {
        self.0.into_inner().unwrap_or_else(PoisonError::into_inner)
    }
}

impl Store for Scratch {
    fn read(&self, key: &str) -> Option<Value> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(key)
            .filter(|value| !value.is_null())
            .cloned()
    }

    fn write(&self, key: &str, value: Value) {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(key.to_owned(), value);
    }
}

/// What a session holds of what an impersonator's keeps aside, by key.
pub(crate) fn pick(store: &impl Store) -> Map<String, Value> {
    PARKED
        .into_iter()
        .filter_map(|key| Some((key.to_owned(), store.read(key)?)))
        .collect()
}

/// Bring the session down to AAL1 at most, as the PHP package's
/// `lowerToAal1()`, so anything that asks for more asks for the second
/// factor again. Of what it proved, only as much as stays short of AAL2 is
/// kept, what isn't something the user has first: a password beside an
/// authenticator app keeps the password, while an app's code on its own is
/// kept as it is. A session that proved nothing short of AAL2, a passkey
/// that verified the user being both factors at once, keeps nothing. The
/// level the session signed in at isn't touched.
pub(crate) fn lower_to_aal1(store: &impl Store) {
    let stored = store.get::<Map<String, Value>>(KEY).unwrap_or_default();
    let mut entries: Vec<(String, Value, Proof)> = stored
        .into_iter()
        .filter_map(|(key, value)| {
            let proof = serde_json::from_value::<Verification>(value.clone())
                .ok()?
                .proof();
            Some((key, value, proof))
        })
        .collect();

    // What isn't something the user has goes first, so it's what's kept.
    // Stable, so the rest keep their order, as PHP's `uasort()` does.
    entries.sort_by_key(|(_, _, proof)| proof.categories().contains(&Category::Possession));

    let mut kept = Map::new();
    let mut proofs: Vec<Proof> = Vec::new();

    for (key, value, proof) in entries {
        let mut with = proofs.clone();
        with.push(proof.clone());

        if assurance(&with) < 2 {
            kept.insert(key, value);
            proofs.push(proof);
        }
    }

    store.put(KEY, kept);
}

/// Have nothing the session proved count as recent, as the PHP package's
/// `restore()` marks each verification's `authenticated_at` unknown: a
/// page of the user's could have sent the impersonator back.
pub(crate) fn never_recent(store: &impl Store) {
    let mut stored = store.get::<Map<String, Value>>(KEY).unwrap_or_default();

    for value in stored.values_mut() {
        if let Value::Object(verification) = value {
            verification.insert("authenticated_at".into(), Value::from(Proof::UNKNOWN));
        }
    }

    store.put(KEY, stored);
}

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
    // Only there when a factor said, so a verification of any other factor
    // keeps the shape it always had.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    authenticated_at: Option<i64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    provider_amr: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    provider_acr: Option<String>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    signs_in: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    of_replaced_codes: bool,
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
            authenticated_at: proof.authenticated_at,
            provider_amr: proof.provider_amr.clone(),
            provider_acr: proof.provider_acr.clone(),
            signs_in: proof.signs_in,
            of_replaced_codes: proof.of_replaced_codes,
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
            authenticated_at: self.authenticated_at,
            provider_amr: self.provider_amr.clone(),
            provider_acr: self.provider_acr.clone(),
            // What it proved when it was proved, as the PHP package reads
            // a verification back, whatever the factor says now.
            recorded: Some(Categories::named(&self.categories)),
            signs_in: self.signs_in,
            of_replaced_codes: self.of_replaced_codes,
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

/// A proof as the session keeps it: under its authenticator's ID, or its
/// factor's key for one with no row of its own.
#[cfg(feature = "testing")]
pub(crate) fn entry(proof: &Proof) -> Option<(String, Value)> {
    let key = proof
        .authenticator
        .clone()
        .unwrap_or_else(|| proof.factor.key().to_owned());

    Some((key, serde_json::to_value(Verification::of(proof)).ok()?))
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
/// before, and confirms nothing. A sign in at a provider that happened
/// earlier counts from then ([`Proof::proved_at`]).
pub(crate) fn confirm(session: &Session, proved: &[Proof], added: &[Proof]) {
    record(session, proved);

    let proved_at = added.iter().map(Proof::proved_at).max().unwrap_or(0);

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
pub(crate) fn touch(session: &impl Store, config: &KeyringConfig) {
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
pub(crate) fn ends_on_lapse(session: &impl Store, config: &KeyringConfig) -> bool {
    config.sessions.end_on_lapse && session.get::<u8>(SIGNED_IN).unwrap_or(0) > 0
}

/// Why the level the session signed in at no longer holds, when it doesn't
/// and `sessions.end_on_lapse` is on, as the PHP package's
/// `SessionAssurance::lapse()`: `idle` past its idle limit, `expired` past
/// its overall one. Proving every factor for the level again in time starts
/// both over. A session Keyring didn't sign in itself never lapses.
pub(crate) fn lapse(session: &impl Store, config: &KeyringConfig) -> Option<&'static str> {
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
fn counts_from(session: &impl Store, config: &KeyringConfig, level: u8) -> i64 {
    let lapsed = session
        .get::<Map<String, Value>>(LAPSED)
        .and_then(|lapsed| lapsed.get(&level.to_string())?.as_i64())
        .unwrap_or(0);

    (unix_now() - config.sessions.absolute_for(level)).max(lapsed)
}

/// Everything recorded, whether or not its authenticator is still there.
fn recorded(session: &impl Store) -> Vec<Proof> {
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
pub(crate) async fn all(session: &(impl Store + Sync)) -> laravel::Result<Vec<Proof>> {
    kept(session, None).await
}

/// What still counts, as [`all`], of `owner`'s own authenticators alone
/// when one is given.
async fn kept(
    session: &(impl Store + Sync),
    owner: Option<&Account>,
) -> laravel::Result<Vec<Proof>> {
    let since = unix_now().saturating_sub(Proof::REPLACED_FOR);
    let proved: Vec<Proof> = recorded(session)
        .into_iter()
        .filter(|proof| !proof.of_replaced_codes || proof.at >= since)
        .collect();
    let ids: Vec<&str> = proved
        .iter()
        .filter_map(|proof| proof.authenticator.as_deref())
        .collect();

    if ids.is_empty() {
        return Ok(proved);
    }

    let rows = match owner {
        Some(owner) => {
            let (kind, id) = (&owner.kind, owner.id);

            db::query!(
                "SELECT id FROM keyring_authenticators
                WHERE id IN ({...ids}) AND authenticatable_type = {kind} AND authenticatable_id = {id}
                    AND confirmed_at IS NOT NULL"
            )
            .select()
            .await?
        }
        None => {
            db::query!(
                "SELECT id FROM keyring_authenticators
                WHERE id IN ({...ids}) AND confirmed_at IS NOT NULL"
            )
            .select()
            .await?
        }
    };
    let kept: Vec<String> = rows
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

/// What a session proved that still counts, read once, for the questions a
/// step-up asks of it: the level it holds, what counts toward one, and
/// what was proved since a moment.
pub(crate) struct Counted<'a, S> {
    session: &'a S,
    all: Vec<Proof>,
}

impl<'a, S: Store + Sync> Counted<'a, S> {
    /// What the session proved that still counts ([`all`]).
    pub(crate) async fn of(session: &'a S) -> laravel::Result<Self> {
        Ok(Self {
            session,
            all: all(session).await?,
        })
    }

    /// What the session proved with `owner`'s own authenticators, and the
    /// factors with none, such as the password.
    pub(crate) async fn of_owner(session: &'a S, owner: &Account) -> laravel::Result<Self> {
        Ok(Self {
            session,
            all: kept(session, Some(owner)).await?,
        })
    }

    /// A session that counts as having proved nothing.
    pub(crate) fn nothing(session: &'a S) -> Self {
        Self {
            session,
            all: Vec::new(),
        }
    }

    /// The highest level held from what was proved at or after `since`,
    /// as [`level_since`].
    pub(crate) fn level(&self, config: &KeyringConfig, since: i64) -> u8 {
        [3, 2, 1]
            .into_iter()
            .find(|level| {
                let from = counts_from(self.session, config, *level).max(since);
                let counting: Vec<Proof> = self
                    .all
                    .iter()
                    .filter(|proof| proof.at >= from)
                    .cloned()
                    .collect();

                Requirement::for_level(*level).is_met_by(&counting)
            })
            .unwrap_or(0)
    }

    /// What still counts toward `level`, as [`counting_toward`].
    pub(crate) fn counting_toward(&self, config: &KeyringConfig, level: u8) -> Vec<Proof> {
        let from = counts_from(self.session, config, level);

        self.all
            .iter()
            .filter(|proof| proof.at >= from)
            .cloned()
            .collect()
    }

    /// What was proved at or after `since`, in seconds: what a fresh
    /// verification asks. It goes by when each one was really proved
    /// ([`Proof::proved_at_if_known`]), so a sign in at a provider nobody
    /// typed anything for doesn't count as recent.
    pub(crate) fn since(&self, since: i64) -> Vec<Proof> {
        self.all
            .iter()
            .filter(|proof| proof.proved_at_if_known().is_some_and(|at| at >= since))
            .cloned()
            .collect()
    }

    /// What was proved at or after `since`, and what can't say when it was
    /// proved ([`Proof::UNKNOWN`]) by when it was checked (`at`), as the PHP
    /// package's `SessionAssurance::provedOrCameBackSince()`.
    pub(crate) fn proved_or_came_back_since(&self, since: i64) -> Vec<Proof> {
        self.all
            .iter()
            .filter(|proof| proof.proved_at_if_known().unwrap_or(proof.at) >= since)
            .cloned()
            .collect()
    }
}

/// The recovery codes used in this session that should keep counting if
/// their set is replaced now, as the PHP package's
/// `SessionAssurance::recoveryCodesUsed()`: one of an established set, or
/// one this session already replaced.
pub(crate) async fn recovery_codes_used(
    session: &Session,
    owner: &Account,
    authenticators: &[crate::login::authenticators::Authenticator],
    config: &KeyringConfig,
) -> laravel::Result<Vec<Proof>> {
    if !recorded(session)
        .iter()
        .any(|proof| proof.factor == Factor::Recovery)
    {
        return Ok(Vec::new());
    }

    let established: Vec<&crate::login::authenticators::Authenticator> = authenticators
        .iter()
        .filter(|authenticator| {
            authenticator.factor == Factor::Recovery
                && crate::login::keyring::is_established(authenticator, config)
        })
        .collect();

    Ok(kept(session, Some(owner))
        .await?
        .into_iter()
        .filter(|proof| {
            proof.factor == Factor::Recovery
                && (proof.of_replaced_codes || established.iter().any(|set| proof.is_of(set)))
        })
        .collect())
}

/// Re-key proofs of replaced recovery codes in this session onto the newly
/// created set with `of_replaced_codes = true`, as the PHP package's
/// `SessionAssurance::recoveryCodesReplaced()`.
pub(crate) fn recovery_codes_replaced(session: &Session, used: &[Proof], new_set_id: Option<&str>) {
    let Some(now_id) = new_set_id else {
        return;
    };

    if used.is_empty() {
        return;
    }

    let mut stored = session.get::<Map<String, Value>>(KEY).unwrap_or_default();

    for proof in used {
        if proof.authenticator.as_deref() == Some(now_id) {
            continue;
        }

        if let Some(old_id) = proof.authenticator.as_deref() {
            stored.remove(old_id);
        }

        let updated = Proof {
            authenticator: Some(now_id.to_owned()),
            of_replaced_codes: true,
            ..proof.clone()
        };

        if let Ok(value) = serde_json::to_value(Verification::of(&updated)) {
            stored.insert(now_id.to_owned(), value);
        }
    }

    session.put(KEY, stored);
}

/// The highest level the session holds now, as the PHP package's
/// `SessionAssurance::level()`: each level from what still counts toward it
/// on its own clock.
pub(crate) async fn level(
    session: &(impl Store + Sync),
    config: &KeyringConfig,
) -> laravel::Result<u8> {
    level_since(session, config, 0).await
}

/// The highest level the session holds from what was proved at or after
/// `since` alone, as the PHP package's `SessionAssurance::level($since)`:
/// each level still on its own clock.
pub(crate) async fn level_since(
    session: &(impl Store + Sync),
    config: &KeyringConfig,
    since: i64,
) -> laravel::Result<u8> {
    Ok(Counted::of(session).await?.level(config, since))
}

/// What the session proved that still counts toward `level`, on that
/// level's own clock, as the PHP package's
/// `SessionAssurance::countingToward()`.
pub(crate) async fn counting_toward(
    session: &(impl Store + Sync),
    config: &KeyringConfig,
    level: u8,
) -> laravel::Result<Vec<Proof>> {
    Ok(Counted::of(session).await?.counting_toward(config, level))
}

#[cfg(test)]
mod tests {
    use serde_json::json;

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
            Proof {
                recorded: Some(Categories::of([Category::Possession, Category::Inherence])),
                ..proof
            }
        );
    }

    #[test]
    fn a_proof_read_back_counts_for_what_was_recorded() {
        // An authenticator app's code recorded as something the user knows,
        // as an application's own factor recorded under categories it has
        // since changed would be.
        let read = serde_json::from_value::<Verification>(json!({
            "factor": "totp",
            "authenticator": "app",
            "categories": ["knowledge"],
            "at": 1_700_000_000,
        }))
        .unwrap()
        .proof();
        let password = Proof::new(Factor::Password);

        assert_eq!(read.categories(), [Category::Knowledge]);
        // So beside a password it's one kind of factor, as the PHP
        // package's requirement counts it, not two.
        assert!(!Requirement::aal2().is_met_by(&[password.clone(), read]));
        assert!(Requirement::aal2().is_met_by(&[password, Proof::by(Factor::Totp, "app")]));
    }

    fn parked(proofs: &[Proof]) -> Scratch {
        let stored: Map<String, Value> = proofs
            .iter()
            .map(|proof| {
                (
                    proof
                        .authenticator
                        .clone()
                        .unwrap_or_else(|| proof.factor.key().to_owned()),
                    serde_json::to_value(Verification::of(proof)).unwrap(),
                )
            })
            .collect();

        Scratch::of(Map::from_iter([(KEY.to_owned(), Value::Object(stored))]))
    }

    fn kept(scratch: &Scratch) -> Vec<String> {
        scratch
            .get::<Map<String, Value>>(KEY)
            .unwrap_or_default()
            .keys()
            .cloned()
            .collect()
    }

    #[test]
    fn coming_back_keeps_only_what_falls_short_of_aal2_what_the_user_knows_first() {
        let password = Proof {
            at: 1_700_000_000,
            ..Proof::new(Factor::Password)
        };
        let app = Proof {
            at: 1_700_000_000,
            ..Proof::by(Factor::Totp, "app")
        };
        let both_at_once = Proof {
            user_verified: true,
            at: 1_700_000_000,
            ..Proof::by(Factor::Passkey, "key")
        };

        let scratch = parked(&[app.clone(), password]);
        lower_to_aal1(&scratch);
        assert_eq!(kept(&scratch), ["password"]);

        let scratch = parked(&[app]);
        lower_to_aal1(&scratch);
        assert_eq!(kept(&scratch), ["app"]);

        let scratch = parked(&[both_at_once]);
        lower_to_aal1(&scratch);
        assert!(kept(&scratch).is_empty());
    }

    #[test]
    fn nothing_put_back_counts_as_recent() {
        let scratch = parked(&[Proof {
            at: 1_700_000_000,
            ..Proof::new(Factor::Password)
        }]);

        never_recent(&scratch);

        let proved = recorded(&scratch);
        assert!(proved[0].never_recent());
        assert_eq!(proved[0].proved_at_if_known(), None);
    }

    #[test]
    fn what_an_impersonators_session_parks_is_what_it_proved_and_its_clocks() {
        let scratch = Scratch::default();
        scratch.put(KEY, json!({}));
        scratch.put(ACTIVE, 10);
        scratch.put("keyring.session", "not this");

        assert_eq!(pick(&scratch).keys().collect::<Vec<_>>(), [KEY, ACTIVE]);
    }

    #[test]
    fn a_providers_say_is_only_kept_when_it_made_one() {
        let proof = Proof {
            at: 1_700_000_000,
            authenticated_at: Some(Proof::UNKNOWN),
            provider_amr: vec!["pwd".into(), "mfa".into()],
            provider_acr: Some("urn:acr:2".into()),
            ..Proof::by(Factor::Sso, "link")
        };
        let kept = serde_json::to_value(Verification::of(&proof)).unwrap();

        assert_eq!(
            kept,
            serde_json::json!({
                "factor": "sso",
                "authenticator": "link",
                "categories": ["knowledge"],
                "phishing_resistant": false,
                "at": 1_700_000_000,
                "device_bound": false,
                "attested": false,
                "authenticated_at": 0,
                "provider_amr": ["pwd", "mfa"],
                "provider_acr": "urn:acr:2",
            })
        );
        assert_eq!(
            serde_json::from_value::<Verification>(kept)
                .unwrap()
                .proof(),
            Proof {
                recorded: Some(Categories::of([Category::Knowledge])),
                ..proof.clone()
            }
        );
        assert_eq!(proof.proved_at_if_known(), None);
    }
}
