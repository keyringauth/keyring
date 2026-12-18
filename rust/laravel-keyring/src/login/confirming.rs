//! Whether a user confirmed that it's their account, and what would, as the
//! PHP package's `Keyring\Login\Confirming` and `Keyring\Enums\Confirms`.
//!
//! Only what the account counts on ([`keyring::counted`]) can say so, and as
//! much of that as signing in takes, with a second factor if there is one.
//! Where nothing of it can, nobody confirms: what's new may be somebody
//! else's. It never asks for one method in particular, such as a key that
//! says it stays on its device, unless the policy does.
//!
//! To add or change anything ([`Confirms::Change`]), it also takes something
//! the user has from an account with anything of the kind, however new that
//! is. Not to take away what's new or sign others out ([`Confirms::TakeAway`]):
//! any sign in of the owner's will do, also with a provider that never says
//! when they signed in there.

use serde::{Deserialize, Serialize};

use super::attempts::Purpose;
use super::authenticators::Authenticator;
use super::factor::Proof;
use super::keyring;
use super::requirement::{self, Requirement};
use crate::config::KeyringConfig;

/// What a confirm is for, as the PHP package's `Keyring\Enums\Confirms`:
/// decides what counts toward it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub(crate) enum Confirms {
    /// Adding or changing something on the account (`keyring.fresh`): takes
    /// what the account counts on, plus something the user has when the
    /// account has one.
    Change,
    /// Taking away something new or ending other sessions (`keyring.owner`):
    /// takes only what the account counts on, including a provider that
    /// never says when they signed in.
    TakeAway,
    /// Reaching a counted assurance level (such as impersonation's AAL2):
    /// takes what the account counts on, never a code of a new recovery set.
    Level,
    /// A direct visit to `/confirm`, with no action waiting behind it.
    Visit,
}

/// Answers what confirming requires, whether proofs meet it, what options to
/// offer next, and whether confirming is possible at all.
pub(crate) struct Confirming<'a, 'c> {
    all: &'a [Authenticator],
    changed_at: Option<i64>,
    config: &'c KeyringConfig,
    at: Option<i64>,
}

impl<'a, 'c> Confirming<'a, 'c> {
    pub(crate) fn new(
        all: &'a [Authenticator],
        changed_at: Option<i64>,
        config: &'c KeyringConfig,
    ) -> Self {
        Self {
            all,
            changed_at,
            config,
            at: None,
        }
    }

    #[cfg(test)]
    pub(crate) fn at(
        all: &'a [Authenticator],
        changed_at: Option<i64>,
        config: &'c KeyringConfig,
        at: i64,
    ) -> Self {
        Self {
            all,
            changed_at,
            config,
            at: Some(at),
        }
    }

    /// What it takes of what the account counts on, as the PHP package's
    /// `Confirming::requirement()`.
    pub(crate) fn requirement(
        &self,
        policy: &Requirement,
        recently: bool,
        also: Option<&Requirement>,
    ) -> Requirement {
        let counted = keyring::counted_at(self.all, self.changed_at, self.config, self.at);
        let owners = keyring::with_possessions_to_answer(
            &if recently {
                keyring::freshly_provable(&counted, self.config)
            } else {
                counted
            },
            Purpose::Confirm,
            self.config,
        );

        let aal2 = keyring::reachable_at(&owners, Requirement::aal2(), self.config, self.at);
        let mut req = keyring::reachable_at(&owners, policy.at_least(&aal2), self.config, self.at);

        if !keyring::possessions(&owners, self.config).is_empty() {
            req = req.at_least(&Requirement::aal1().including_possession());
        }

        if let Some(also) = also {
            req = req.at_least(also);
        }

        if recently {
            req = req.freshly_proved();
        }

        if req.factors < 2 {
            req.without_recovery_codes()
        } else {
            req
        }
    }

    /// Whether what they proved is enough of what the account counts on, as
    /// the PHP package's `Confirming::isMet()`.
    pub(crate) fn is_met(
        &self,
        requirement: &Requirement,
        proved: &[Proof],
        for_: Confirms,
    ) -> bool {
        let usable = self.usable(requirement, for_);
        let counting = keyring::verifications_of(&usable, self.all, proved);

        requirement.is_met_by(&counting)
            && (for_ != Confirms::Change || self.has_shown_possession(proved))
    }

    /// What would bring them closer to that, in the order to offer it, as
    /// the PHP package's `Confirming::options()`.
    pub(crate) fn options(
        &self,
        requirement: &Requirement,
        proved: &[Proof],
        for_: Confirms,
    ) -> Vec<&'a Authenticator> {
        let usable = self.usable(requirement, for_);
        let counting = keyring::verifications_of(&usable, self.all, proved);

        if !self.is_possible(requirement, for_, proved) || self.is_met(requirement, proved, for_) {
            return Vec::new();
        }

        if !requirement.is_met_by(&counting) {
            let pool = if for_ == Confirms::Level {
                usable
            } else {
                keyring::counted_at(self.all, self.changed_at, self.config, self.at)
            };

            return requirement
                .options(&counting, &pool, self.config, Purpose::Confirm)
                .into_iter()
                .filter_map(|option| self.all.iter().find(|one| keyring::is_same(one, option)))
                .collect();
        }

        keyring::possessions(self.all, self.config)
            .into_iter()
            .filter(|authenticator| self.can_answer(authenticator))
            .filter_map(|option| self.all.iter().find(|one| keyring::is_same(one, &option)))
            .collect()
    }

    /// Whether the confirm page could get them there, with all they have, as
    /// the PHP package's `Confirming::isPossible()`.
    pub(crate) fn is_possible(
        &self,
        requirement: &Requirement,
        for_: Confirms,
        proved: &[Proof],
    ) -> bool {
        if for_ == Confirms::Level {
            let usable = self.usable(requirement, for_);
            let counting = keyring::verifications_of(&usable, self.all, proved);
            return requirement.can_confirm_with(&usable, &counting, self.config);
        }

        let counted = keyring::counted_at(self.all, self.changed_at, self.config, self.at);
        let pool = if requirement.accepts_recovery_codes {
            counted
        } else {
            keyring::without_fallbacks(&counted)
        };

        requirement.can_confirm(&pool, self.config)
    }

    /// What can answer it. A code of a new set of recovery codes doesn't
    /// reach a level for someone else's account, also beside another factor.
    fn usable(&self, requirement: &Requirement, for_: Confirms) -> Vec<Authenticator> {
        let counted = keyring::counted_at(self.all, self.changed_at, self.config, self.at);

        if requirement.accepts_recovery_codes && for_ != Confirms::Level {
            counted
        } else {
            keyring::without_new_recovery_codes(&counted, self.config, self.at)
        }
    }

    /// Whether they proved something they have, where the account has that.
    /// With one it counts on, the requirement already asks for it. One the
    /// confirm page can't ask for isn't waited for.
    fn has_shown_possession(&self, proved: &[Proof]) -> bool {
        let possessions: Vec<Authenticator> = keyring::possessions(self.all, self.config)
            .into_iter()
            .filter(|authenticator| self.can_answer(authenticator))
            .collect();

        if possessions.is_empty() {
            return true;
        }

        let counted = keyring::counted_at(self.all, self.changed_at, self.config, self.at);

        if keyring::possessions(&counted, self.config)
            .iter()
            .any(|authenticator| self.can_answer(authenticator))
        {
            return true;
        }

        proved.iter().any(|proof| {
            possessions
                .iter()
                .any(|authenticator| proof.is_of(authenticator))
        })
    }

    fn can_answer(&self, authenticator: &Authenticator) -> bool {
        requirement::answers(authenticator, Purpose::Confirm, self.config)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use serde_json::{Map, Value};

    use super::*;
    use crate::login::{Categories, Category, Factor};
    use crate::sso::{SsoFreshness, SsoProvider};

    const NOW: i64 = 1_800_000_000;
    const DAY: i64 = 86_400;

    /// One sign-in method on a test account: (name, kind, days_ago, password_typed).
    type Spec = (&'static str, &'static str, Option<i64>, bool);

    fn test_config() -> KeyringConfig {
        crate::primary::register_traits_for_test(
            "badge",
            crate::primary::Traits {
                categories: Categories::of([Category::Possession]),
                answers_challenges: false,
                phishing_resistant: false,
                device_bound: false,
                priority: 5,
                error_key: "badge",
                enrollable: false,
                multiple: false,
            },
        );

        let mut config = KeyringConfig::default();
        config.features.sso = true;
        config.sso.providers = vec![
            SsoProvider::oidc("fresh", "https://idp.test", "id", Some("secret".to_owned())),
            SsoProvider {
                freshness: Some(SsoFreshness::Never),
                ..SsoProvider::oidc("never", "https://idp.test", "id", Some("secret".to_owned()))
            },
            // One whose client_id is empty, so it can't be built right now.
            SsoProvider {
                client_id: String::new(),
                ..SsoProvider::oidc(
                    "broken",
                    "https://broken.example",
                    "",
                    Some("secret".to_owned()),
                )
            },
            // A Microsoft tenant named by its domain, which could be any.
            SsoProvider::microsoft(
                "tenant",
                Some("acme.example".to_owned()),
                "id",
                Some("secret".to_owned()),
            ),
        ];
        config
    }

    fn build_authenticators(specs: &[Spec]) -> Vec<Authenticator> {
        let mut all = Vec::new();
        for &(name, kind, days, with_password) in specs {
            let created_at = days.map(|d| NOW - d * DAY);
            if name == "password" {
                all.push(Authenticator {
                    created_at,
                    ..Authenticator::password()
                });
                continue;
            }

            let factor_key = match kind {
                "never" | "gone" | "fresh" | "renamed" | "broken" | "maybe" => "sso",
                other => other,
            };
            let factor = Factor::from_key(factor_key);
            let mut meta = Map::new();
            meta.insert("provider".to_owned(), Value::String(kind.to_owned()));
            let issuer = match kind {
                "fresh" | "never" | "renamed" => "https://idp.test".to_owned(),
                "maybe" => {
                    "https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0"
                        .to_owned()
                }
                other => format!("https://{other}.example"),
            };
            meta.insert("issuer".to_owned(), Value::String(issuer));
            if !with_password {
                meta.insert(
                    keyring::ADDED_WITHOUT_PASSWORD.to_owned(),
                    Value::Bool(true),
                );
            }

            all.push(Authenticator {
                id: name.to_owned(),
                factor,
                name: name.to_owned(),
                is_default: false,
                secret: (kind == "recovery").then(|| r#"["a code"]"#.to_owned()),
                meta,
                credential_id: None,
                transports: Vec::new(),
                created_at,
                last_used_at: None,
                attestation: None,
            });
        }
        all
    }

    fn proved_with(all: &[Authenticator], names: &[&str], config: &KeyringConfig) -> Vec<Proof> {
        names
            .iter()
            .map(|&name| {
                let replaced = name.ends_with('*');
                let target = name.trim_end_matches('*');
                let auth = all
                    .iter()
                    .find(|one| {
                        if one.is_virtual() {
                            target == "password"
                        } else {
                            one.id == target
                        }
                    })
                    .unwrap_or_else(|| panic!("missing authenticator [{target}]"));

                let mut proof = keyring::verified(auth, None, config);
                proof.at = NOW;
                if auth.link_provider() == Some("never") {
                    proof.authenticated_at = Some(Proof::UNKNOWN);
                }
                if replaced {
                    proof.of_replaced_codes = true;
                }
                proof
            })
            .collect()
    }

    fn policy_for(all: &[Authenticator], config: &KeyringConfig) -> Requirement {
        keyring::reachable_at(all, Requirement::aal2().if_enrolled(), config, Some(NOW))
    }

    #[test]
    fn knows_what_a_proof_is_good_for() {
        let config = test_config();

        let password: Spec = ("password", "password", None, true);
        let work: Spec = ("work", "fresh", Some(30), true);
        let app: Spec = ("app", "totp", Some(30), true);
        let two = [password, app];
        let vouched = [password, ("app", "totp", Some(1), true)];
        let unvouched = [password, ("new", "totp", Some(1), false)];
        let linked = [work, ("new", "totp", Some(1), false)];
        let key = [password, app, ("new", "passkey", Some(1), false)];
        let settled = [password, app, ("new", "passkey", Some(8), false)];
        let keys = [
            ("old", "passkey", Some(30), true),
            ("new", "passkey", Some(1), false),
        ];
        let never: Spec = ("github", "never", Some(30), true);
        let young = [
            ("work", "fresh", Some(2), false),
            ("new", "totp", Some(1), false),
        ];
        let began = [
            ("github", "never", Some(2), false),
            ("new", "passkey", Some(1), false),
        ];
        let left: Spec = ("new", "passkey", Some(3), false);
        let given = [("password", "password", Some(2), true), left];
        let second = [
            ("password", "password", Some(2), true),
            ("new", "passkey", Some(2), false),
        ];
        let badge = [password, ("badge", "badge", Some(30), true)];

        type Case = (
            &'static str,
            Vec<Spec>,
            Vec<&'static str>,
            bool,
            bool,
            Option<i64>,
            Option<bool>,
        );

        let cases: Vec<Case> = vec![
            (
                "a password, proved",
                vec![password],
                vec!["password"],
                true,
                true,
                None,
                None,
            ),
            (
                "a password, and nothing proved",
                vec![password],
                vec![],
                false,
                false,
                None,
                None,
            ),
            (
                "two factors, both",
                two.to_vec(),
                vec!["password", "app"],
                true,
                true,
                None,
                None,
            ),
            (
                "two factors, the password alone",
                two.to_vec(),
                vec!["password"],
                false,
                false,
                None,
                None,
            ),
            (
                "two factors, the app alone",
                two.to_vec(),
                vec!["app"],
                false,
                false,
                None,
                None,
            ),
            (
                "vouched for, both",
                vouched.to_vec(),
                vec!["password", "app"],
                true,
                true,
                None,
                None,
            ),
            (
                "vouched for, the password alone",
                vouched.to_vec(),
                vec!["password"],
                false,
                false,
                None,
                None,
            ),
            (
                "a password and a new app, the password alone",
                unvouched.to_vec(),
                vec!["password"],
                false,
                true,
                None,
                None,
            ),
            (
                "a password and a new app, the app alone",
                unvouched.to_vec(),
                vec!["new"],
                false,
                false,
                None,
                None,
            ),
            (
                "a password and a new app, both",
                unvouched.to_vec(),
                vec!["password", "new"],
                true,
                true,
                None,
                None,
            ),
            (
                "a provider and a new app, the provider",
                linked.to_vec(),
                vec!["work"],
                false,
                true,
                None,
                None,
            ),
            (
                "a provider and a new app, the app alone",
                linked.to_vec(),
                vec!["new"],
                false,
                false,
                None,
                None,
            ),
            (
                "a provider and a new app, both",
                linked.to_vec(),
                vec!["work", "new"],
                true,
                true,
                None,
                None,
            ),
            (
                "two factors and a new key, the key alone",
                key.to_vec(),
                vec!["new"],
                false,
                false,
                None,
                None,
            ),
            (
                "two factors and a new key, the key and the password",
                key.to_vec(),
                vec!["password", "new"],
                false,
                false,
                None,
                None,
            ),
            (
                "two factors and a new key, the two",
                key.to_vec(),
                vec!["password", "app"],
                true,
                true,
                None,
                None,
            ),
            (
                "two factors and a key of last week, the two",
                settled.to_vec(),
                vec!["password", "app"],
                true,
                true,
                None,
                None,
            ),
            (
                "two factors and a key of last week, one of the two",
                settled.to_vec(),
                vec!["password"],
                false,
                false,
                None,
                None,
            ),
            (
                "two factors and a key of last week, the key",
                settled.to_vec(),
                vec!["new"],
                true,
                true,
                None,
                None,
            ),
            (
                "a key and a new one, the old",
                keys.to_vec(),
                vec!["old"],
                true,
                true,
                None,
                None,
            ),
            (
                "a key and a new one, the new",
                keys.to_vec(),
                vec!["new"],
                false,
                false,
                None,
                None,
            ),
            (
                "a provider that never says when, by itself",
                vec![never],
                vec!["github"],
                false,
                true,
                None,
                None,
            ),
            (
                "a provider that never says when, and an app",
                vec![never, app],
                vec!["github", "app"],
                true,
                true,
                None,
                None,
            ),
            (
                "a provider that never says when, and the app alone",
                vec![never, app],
                vec!["app"],
                true,
                true,
                None,
                None,
            ),
            (
                "a new account and a newer app, what it began with",
                young.to_vec(),
                vec!["work"],
                false,
                true,
                None,
                None,
            ),
            (
                "a new account and a newer app, the app",
                young.to_vec(),
                vec!["new"],
                false,
                false,
                None,
                None,
            ),
            (
                "a new account and a newer app, both",
                young.to_vec(),
                vec!["work", "new"],
                true,
                true,
                None,
                None,
            ),
            (
                "a new account that began with what can't confirm, what was added",
                began.to_vec(),
                vec!["new"],
                false,
                false,
                None,
                None,
            ),
            (
                "a new account that began with what can't confirm, that",
                began.to_vec(),
                vec!["github"],
                false,
                true,
                None,
                None,
            ),
            (
                "only what was new beside what is gone",
                vec![left],
                vec!["new"],
                false,
                false,
                Some(2),
                None,
            ),
            (
                "only what came after what is gone",
                vec![left],
                vec!["new"],
                true,
                true,
                Some(4),
                None,
            ),
            (
                "a password, and what was new beside what is gone",
                vec![password, left],
                vec!["password"],
                false,
                true,
                Some(2),
                None,
            ),
            (
                "a password that support set, that",
                given.to_vec(),
                vec!["password"],
                false,
                true,
                Some(2),
                None,
            ),
            (
                "a password that support set, what was new beside the one before",
                given.to_vec(),
                vec!["new"],
                false,
                false,
                Some(2),
                None,
            ),
            (
                "a password that support set beside an old app, both",
                vec![given[0], given[1], app],
                vec!["password", "app"],
                true,
                true,
                Some(2),
                Some(true),
            ),
            (
                "a password that support set beside an old app, what was new",
                vec![given[0], given[1], app],
                vec!["new"],
                false,
                false,
                Some(2),
                None,
            ),
            (
                "a password that support set, what somebody added that second",
                second.to_vec(),
                vec!["new"],
                false,
                false,
                Some(2),
                None,
            ),
            (
                "a password that support set in the second that somebody added something",
                second.to_vec(),
                vec!["password"],
                false,
                true,
                Some(2),
                None,
            ),
            (
                "something else that support gave them",
                vec![("given", "passkey", Some(2), false)],
                vec!["given"],
                true,
                true,
                Some(2),
                Some(true),
            ),
            (
                "what was there for longer than that",
                vec![("old", "passkey", Some(30), true), left],
                vec!["old"],
                true,
                true,
                Some(2),
                None,
            ),
            (
                "a provider that's gone and a password of this week, the password",
                vec![
                    ("work", "gone", Some(30), true),
                    ("password", "password", Some(6), false),
                ],
                vec!["password"],
                true,
                true,
                None,
                None,
            ),
            (
                "a provider that's gone and a password of this week, what came after",
                vec![
                    ("work", "gone", Some(30), true),
                    ("password", "password", Some(6), false),
                    ("new", "passkey", Some(1), false),
                ],
                vec!["new"],
                false,
                false,
                None,
                None,
            ),
            (
                "two factors and new codes, the password and a code",
                vec![password, app, ("codes", "recovery", Some(1), true)],
                vec!["password", "codes"],
                true,
                true,
                None,
                None,
            ),
            (
                "two factors and new codes, a code alone",
                vec![password, app, ("codes", "recovery", Some(1), true)],
                vec!["codes"],
                false,
                false,
                None,
                None,
            ),
            (
                "a provider that never says when, an app and new codes, a code alone",
                vec![never, app, ("codes", "recovery", Some(1), true)],
                vec!["codes"],
                false,
                false,
                None,
                None,
            ),
            (
                "new codes, and one of the set before",
                vec![never, app, ("codes", "recovery", Some(0), true)],
                vec!["github", "codes*"],
                true,
                true,
                None,
                Some(true),
            ),
            (
                "new codes, and one of those",
                vec![never, app, ("codes", "recovery", Some(0), true)],
                vec!["github", "codes"],
                false,
                true,
                None,
                None,
            ),
            (
                "a provider under another name, that",
                vec![("work", "renamed", Some(30), true), left],
                vec!["work"],
                false,
                true,
                None,
                None,
            ),
            (
                "a provider under another name, what came after",
                vec![("work", "renamed", Some(30), true), left],
                vec!["new"],
                false,
                false,
                None,
                None,
            ),
            (
                "a provider that can't be built, that",
                vec![("work", "broken", Some(30), true), left],
                vec!["work"],
                false,
                true,
                None,
                None,
            ),
            (
                "a provider that can't be built, and nothing proved",
                vec![("work", "broken", Some(30), true), left],
                vec![],
                false,
                false,
                None,
                None,
            ),
            (
                "a provider that nobody can say is there, what came after",
                vec![("work", "maybe", Some(30), true), left],
                vec!["new"],
                false,
                false,
                None,
                None,
            ),
            (
                "a provider that can't be built, what came after",
                vec![("work", "broken", Some(30), true), left],
                vec!["new"],
                false,
                false,
                None,
                None,
            ),
            (
                "a factor the app dropped, and the password",
                vec![password, ("gone", "dropped", Some(1), false)],
                vec!["password"],
                false,
                true,
                None,
                None,
            ),
            (
                "a factor the app dropped, and nothing proved",
                vec![password, ("gone", "dropped", Some(1), false)],
                vec![],
                false,
                false,
                None,
                None,
            ),
            (
                "a factor the app dropped long ago, and two others",
                vec![password, app, ("gone", "dropped", Some(30), true)],
                vec!["password", "app"],
                false,
                true,
                None,
                None,
            ),
            (
                "a way in that no page can ask for, and the password",
                badge.to_vec(),
                vec!["password"],
                true,
                true,
                None,
                None,
            ),
            (
                "a way in that no page can ask for, and nothing proved",
                badge.to_vec(),
                vec![],
                false,
                false,
                None,
                None,
            ),
            (
                "a way in that no page can ask for beside a new app, the password alone",
                vec![badge[0], badge[1], ("new", "totp", Some(1), false)],
                vec!["password"],
                false,
                true,
                None,
                None,
            ),
            (
                "an administrator with two factors",
                two.to_vec(),
                vec!["password", "app"],
                true,
                true,
                None,
                Some(true),
            ),
            (
                "an administrator with a passkey",
                vec![("old", "passkey", Some(30), true)],
                vec!["old"],
                true,
                true,
                None,
                Some(true),
            ),
            (
                "an administrator with a new app beside a provider",
                vec![linked[0], linked[1], ("codes", "recovery", Some(1), true)],
                vec!["work", "new"],
                true,
                true,
                None,
                Some(false),
            ),
            (
                "an administrator with one of its recovery codes",
                vec![linked[0], linked[1], ("codes", "recovery", Some(1), true)],
                vec!["work", "codes"],
                false,
                true,
                None,
                Some(false),
            ),
            (
                "an administrator with an old recovery code",
                vec![password, app, ("codes", "recovery", Some(30), true)],
                vec!["password", "codes"],
                true,
                true,
                None,
                Some(true),
            ),
        ];

        for (name, account, proved_names, may_change, may_take_away, lost, reaches_two) in &cases {
            let all = build_authenticators(account);
            let changed_at = lost.map(|d| NOW - d * DAY);
            let confirming = Confirming::at(&all, changed_at, &config, NOW);
            let policy = policy_for(&all, &config);
            let proofs = proved_with(&all, proved_names, &config);
            let recent = confirming.requirement(&policy, true, None);
            let ever = confirming.requirement(&policy, false, None);
            let checks_every = all.iter().all(keyring::is_registered);

            assert_eq!(
                checks_every && confirming.is_met(&recent, &proofs, Confirms::Change),
                *may_change,
                "{name} (Change)"
            );
            assert_eq!(
                confirming.is_met(&recent, &proofs, Confirms::TakeAway)
                    || confirming.is_met(&ever, &proofs, Confirms::TakeAway),
                *may_take_away,
                "{name} (TakeAway)"
            );

            if checks_every {
                assert_eq!(
                    !confirming
                        .options(&recent, &proofs, Confirms::Change)
                        .is_empty(),
                    !*may_change && confirming.is_possible(&recent, Confirms::Change, &[]),
                    "{name} (options)"
                );
            }

            if let Some(reaches) = reaches_two {
                assert_eq!(
                    confirming.is_met(&Requirement::aal2(), &proofs, Confirms::Level),
                    *reaches,
                    "{name} (Level)"
                );
            }
        }

        // Offers what gets them there for every account shape in the table.
        for (name, account, _, _, _, _, _) in &cases {
            let all = build_authenticators(account);
            let confirming = Confirming::at(&all, None, &config, NOW);
            let policy = policy_for(&all, &config);

            for (for_, recently) in [
                (Confirms::Change, true),
                (Confirms::TakeAway, true),
                (Confirms::TakeAway, false),
            ] {
                let requirement = confirming.requirement(&policy, recently, None);
                let mut proved = Vec::new();

                while let Some(first) = confirming.options(&requirement, &proved, for_).first() {
                    let target = if first.is_virtual() {
                        "password"
                    } else {
                        first.id.as_str()
                    };
                    proved.push(proved_with(&all, &[target], &config).remove(0));
                    assert!(proved.len() < 5, "{name} looped in options");
                }

                assert_eq!(
                    confirming.is_met(&requirement, &proved, for_),
                    confirming.is_possible(&requirement, Confirms::Change, &[]),
                    "{name} ({for_:?}, recently={recently})"
                );
            }
        }
    }

    #[test]
    fn asks_for_no_key_in_particular_unless_the_policy_does() {
        let config = test_config();
        let mut all = build_authenticators(&[
            ("bound", "passkey", Some(30), true),
            ("synced", "passkey", Some(30), true),
        ]);
        all[0]
            .meta
            .insert("backup_eligible".to_owned(), Value::Bool(false));
        all[1]
            .meta
            .insert("backup_eligible".to_owned(), Value::Bool(true));

        let confirming = Confirming::at(&all, None, &config, NOW);
        let synced = proved_with(&all, &["synced"], &config);
        let policy = policy_for(&all, &config);

        assert!(confirming.is_met(
            &confirming.requirement(&policy, true, None),
            &synced,
            Confirms::Change,
        ));
        assert!(!confirming.is_met(
            &confirming.requirement(&Requirement::aal2().device_bound(), true, None),
            &synced,
            Confirms::Change,
        ));
    }

    #[test]
    fn keeps_what_a_reset_would_leave_on_something_new_apart() {
        let mut config = test_config();
        let password: Spec = ("password", "password", None, true);
        let app: Spec = ("app", "totp", Some(30), true);
        let two = [password, app];
        let vouched = [password, ("app", "totp", Some(1), true)];
        let key = [password, app, ("new", "passkey", Some(1), false)];

        let cases: Vec<(&str, Vec<Spec>, Vec<&str>)> = vec![
            (
                "the second factor of this week, with its codes",
                vec![vouched[0], vouched[1], ("codes", "recovery", Some(1), true)],
                vec!["app", "codes"],
            ),
            (
                "a passkey of this week",
                vec![password, ("new", "passkey", Some(1), true)],
                vec!["new"],
            ),
            (
                "a passkey beside an older one, as it signs in by itself",
                key.to_vec(),
                vec!["new"],
            ),
            (
                "no other second factor beside an older one",
                vec![
                    two[0],
                    two[1],
                    ("new", "totp", Some(1), false),
                    ("codes", "recovery", Some(1), true),
                ],
                vec![],
            ),
            (
                "what's new of a factor the app dropped",
                vec![two[0], two[1], ("gone", "dropped", Some(1), false)],
                vec!["gone"],
            ),
            (
                "nothing older of one",
                vec![two[0], two[1], ("gone", "dropped", Some(30), true)],
                vec![],
            ),
            (
                "nothing older",
                vec![two[0], two[1], ("codes", "recovery", Some(30), true)],
                vec![],
            ),
            (
                "new codes stay with an older factor",
                vec![two[0], two[1], ("codes", "recovery", Some(1), true)],
                vec![],
            ),
            (
                "a provider, which goes by itself",
                vec![password, ("work", "fresh", Some(1), true)],
                vec![],
            ),
        ];

        for (case, account, expected) in &cases {
            let stored: Vec<Authenticator> = build_authenticators(account)
                .into_iter()
                .filter(|a| !a.is_virtual())
                .collect();
            let mut ids: Vec<String> = keyring::goes_with_reset_at(&stored, &config, 3600, NOW)
                .into_iter()
                .map(|a| a.id)
                .collect();
            ids.sort();
            assert_eq!(ids, *expected, "{case}");
        }

        // Nothing is new for an app that turned established_after off.
        config.authenticator_changes.established_after = Duration::ZERO;
        for (case, account, _) in &cases {
            let stored: Vec<Authenticator> = build_authenticators(account)
                .into_iter()
                .filter(|a| !a.is_virtual())
                .collect();
            assert!(
                keyring::goes_with_reset_at(&stored, &config, 3600, NOW).is_empty(),
                "{case} (established_after = 0)"
            );
        }
    }

    #[test]
    fn knows_when_something_new_would_have_to_take_a_lost_methods_place() {
        let config = test_config();
        let password: Spec = ("password", "password", None, true);
        let app: Spec = ("app", "totp", Some(30), true);
        let two = [password, app];
        let key = [password, app, ("new", "passkey", Some(1), false)];
        let settled = [password, app, ("new", "passkey", Some(8), false)];
        let keys = [
            ("old", "passkey", Some(30), true),
            ("new", "passkey", Some(1), false),
        ];

        let cases: Vec<(&str, Vec<Spec>, &str, bool)> = vec![
            ("the only way in", keys.to_vec(), "old", true),
            ("the only second factor", key.to_vec(), "app", true),
            ("one of two that count", settled.to_vec(), "app", false),
            (
                "the last second factor, with nothing new",
                two.to_vec(),
                "app",
                false,
            ),
            (
                "the password, beside a new key",
                vec![password, ("new", "passkey", Some(1), false)],
                "password",
                true,
            ),
        ];

        for (case, account, lost, held) in cases {
            let all = build_authenticators(&account);
            let left: Vec<Authenticator> = all
                .iter()
                .filter(|one| {
                    if lost == "password" {
                        one.factor != Factor::Password
                    } else {
                        one.id != lost
                    }
                })
                .cloned()
                .collect();

            assert_eq!(
                keyring::would_rest_on_new_at(&all, &left, None, false, &config, Some(NOW)),
                held,
                "{case}"
            );
        }
    }

    #[test]
    fn knows_whats_a_loss_and_when_that_says_something_of_what_stays() {
        let config = test_config();
        let password: Spec = ("password", "password", None, true);
        let work: Spec = ("work", "fresh", Some(30), true);
        let app: Spec = ("app", "totp", Some(30), true);
        let two = [password, app];
        let left: Spec = ("new", "passkey", Some(3), false);
        let given = [("password", "password", Some(2), true), left];
        let young = [
            ("work", "fresh", Some(2), false),
            ("new", "totp", Some(1), false),
        ];

        type LossCase = (
            &'static str,
            Vec<Spec>,
            Option<i64>,
            &'static str,
            bool,
            bool,
        );
        let cases: Vec<LossCase> = vec![
            ("a provider", vec![work, left], None, "work", true, true),
            (
                "a provider that can't be built",
                vec![("work", "broken", Some(30), true), left],
                None,
                "work",
                true,
                true,
            ),
            (
                "a provider that nobody can say is there",
                vec![("work", "maybe", Some(30), true), left],
                None,
                "work",
                true,
                true,
            ),
            (
                "a provider the app dropped",
                vec![("work", "gone", Some(30), true), left],
                None,
                "work",
                false,
                false,
            ),
            ("something new", vec![work, left], None, "new", false, false),
            (
                "an app beside an old password",
                two.to_vec(),
                None,
                "app",
                true,
                true,
            ),
            (
                "an app beside a password that support set",
                vec![given[0], given[1], app],
                Some(2),
                "app",
                true,
                false,
            ),
            (
                "that password",
                vec![given[0], given[1], app],
                Some(2),
                "password",
                true,
                true,
            ),
            (
                "the codes of a new account with a provider",
                vec![young[0], young[1], ("codes", "recovery", Some(1), true)],
                None,
                "codes",
                true,
                false,
            ),
            (
                "a provider beside a password of this week",
                vec![work, ("password", "password", Some(1), false)],
                None,
                "work",
                true,
                true,
            ),
        ];

        for (case, account, lost, goes, is_loss, says_whats_new) in cases {
            let all = build_authenticators(&account);
            let changed_at = lost.map(|d| NOW - d * DAY);
            let gone = all
                .iter()
                .find(|one| {
                    if goes == "password" {
                        one.is_virtual()
                    } else {
                        one.id == goes
                    }
                })
                .expect("target authenticator");

            let counted_on = keyring::counts_on_at(gone, &all, changed_at, &config, Some(NOW));
            let rests = keyring::rests_on_what_it_began_with_at(
                &all,
                changed_at,
                std::slice::from_ref(gone),
                &config,
                Some(NOW),
            );
            assert_eq!(counted_on, is_loss, "{case} (counts_on)");
            assert_eq!(
                counted_on && !rests,
                says_whats_new,
                "{case} (says_whats_new)"
            );
        }
    }

    #[test]
    fn takes_the_current_password_unless_it_may_be_somebody_elses() {
        let config = test_config();
        let password: Spec = ("password", "password", None, true);
        let work: Spec = ("work", "fresh", Some(30), true);

        let cases: Vec<(&str, Vec<Spec>, bool)> = vec![
            ("one nobody set from a session", vec![password], true),
            (
                "one of this week beside an older provider",
                vec![work, ("password", "password", Some(1), false)],
                false,
            ),
            (
                "one of last week",
                vec![work, ("password", "password", Some(8), false)],
                true,
            ),
            (
                "the only one there is",
                vec![
                    ("work", "gone", Some(30), true),
                    ("password", "password", Some(6), false),
                ],
                true,
            ),
            ("none", vec![work], false),
        ];

        for (case, account, takes) in cases {
            let all = build_authenticators(&account);
            assert_eq!(
                keyring::takes_current_password_at(&all, None, &config, Some(NOW)),
                takes,
                "{case}"
            );
        }
    }
}
