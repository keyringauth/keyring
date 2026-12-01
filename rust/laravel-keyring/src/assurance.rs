//! What the signed-in user has proved during this session, and when, as the
//! PHP package's `SessionAssurance` keeps it: one entry per authenticator
//! (or factor, for one with no row of its own, like the password), the
//! latest proof of each. A fresh verification goes by when each was proved.
//!
//! Not ported: each level lapsing on its own clock (`sessions.levels`), and
//! `sessions.end_on_lapse`.

use laravel::db;
use laravel::session::Session;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::login::{Category, Factor, Proof, assurance};

/// Where the proofs are kept: the PHP package's `SessionAssurance::KEY`.
pub(crate) const KEY: &str = "keyring.verified";

/// When the session was last active: `SessionAssurance::ACTIVE`.
const ACTIVE: &str = "keyring.active_at";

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
    // Not worked out here: nothing ported asks for a key that can't leave
    // its device, or one its maker vouched for.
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
            phishing_resistant: proof.factor == Factor::Passkey,
            at: proof.at,
            device_bound: false,
            attested: false,
            authenticated_at: proof.authenticated_at,
            provider_amr: proof.provider_amr.clone(),
            provider_acr: proof.provider_acr.clone(),
        }
    }

    fn proof(&self) -> Proof {
        let factor = Factor::from_key(&self.factor);

        Proof {
            user_verified: factor == Factor::Passkey
                && self
                    .categories
                    .iter()
                    .any(|category| category == Category::Inherence.key()),
            authenticator: self.authenticator.clone(),
            at: self.at,
            authenticated_at: self.authenticated_at,
            provider_amr: self.provider_amr.clone(),
            provider_acr: self.provider_acr.clone(),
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
    session.put(ACTIVE, crate::login::unix_now());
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
        SIGNED_IN,
        crate::login::Purpose::Confirm.key(),
        PASSWORD_CONFIRMED_AT,
    ] {
        session.forget(key);
    }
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

/// The level what still counts reaches, as the PHP package's
/// `SessionAssurance::level()` without levels lapsing on their own.
pub(crate) async fn level(session: &Session) -> laravel::Result<u8> {
    Ok(assurance(&all(session).await?))
}

/// What the user proved at or after `since`, in seconds: what a fresh
/// verification asks. It goes by when they really proved each one
/// ([`Proof::proved_at`]), so a sign in at a provider nobody typed anything
/// for doesn't count as recent.
pub(crate) async fn proved_since(session: &Session, since: i64) -> laravel::Result<Vec<Proof>> {
    Ok(all(session)
        .await?
        .into_iter()
        .filter(|proof| proof.proved_at() >= since)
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
            proof
        );
        assert_eq!(proof.proved_at_if_known(), None);
    }
}
