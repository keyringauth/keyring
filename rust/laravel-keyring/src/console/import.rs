//! `keyring:import`, the PHP package's `ImportCommand`, for Fortify's
//! two-factor columns and laravel/passkeys' passkeys.

mod passkeys;

use std::collections::HashMap;

use laravel::console::{Console, clap};
use laravel::db::{self, col};
use laravel::time::Timestamp;
use serde_json::{Map, Value, json};

use super::{FAILURE, SUCCESS, config};
use crate::config::KeyringConfig;
use crate::login::Factor;

/// Copies Fortify's two-factor columns and laravel/passkeys' `passkeys`
/// table into Keyring's authenticators: the authenticator app's secret, the
/// recovery codes as keyed hashes of the codes exactly as Fortify showed
/// them, case included, which keeps them above the 112 random bits OWASP
/// ASVS 5.0.0 (6.5.2) asks of a code stored that way, and each passkey's
/// webauthn-lib `CredentialRecord`, which Keyring stores as laravel/passkeys
/// does. The secrets stay encrypted with the application key, as Fortify
/// kept them and Keyring keeps its own.
///
/// Safe to run more than once: it only fills in users with no sign-in
/// methods in Keyring yet, so a later run can't bring back one a user
/// removed, and a passkey whose credential ID Keyring has already is left
/// alone. It never deletes Fortify's data or the `passkeys` table, so drop
/// them yourself when you're happy.
///
/// It reads the user provider's table (the one `session_user_type` names)
/// unless `--table` names another, and files each authenticator under
/// `authenticatable_type` and the row's ID, as the provider's users are. A
/// passkey's `user_id` is looked for in the same table.
#[derive(clap::Parser)]
#[command(
    name = "keyring:import",
    about = "Import authenticators from Fortify (TOTP, recovery codes and passkeys)"
)]
pub struct Import {
    /// Where to import from (only "fortify" for now)
    source: String,
    /// Show what would be imported without writing anything
    #[arg(long)]
    dry_run: bool,
    /// Also import two factor secrets that were never confirmed, even with the "confirm" option on
    #[arg(long)]
    unconfirmed: bool,
    /// Whether Fortify has its "confirm" option "on" or "off", which this crate can't read from Fortify's config
    #[arg(long)]
    fortify_confirm: Option<String>,
    /// The table the users and Fortify's columns are in: by default the user provider's, as session_user_type names it. Its rows are filed under the provider's authenticatable_type
    #[arg(long)]
    table: Option<String>,
}

/// The table of the provider's users, as `session_user_type` names it
/// (`connection:table`, the PHP package's `RegisteredSession::typeOf()`).
fn provider_table(config: &KeyringConfig) -> &str {
    config
        .session_user_type
        .rsplit_once(':')
        .map_or(config.session_user_type.as_str(), |(_, table)| table)
}

/// A user with Fortify's columns.
#[derive(db::FromRow)]
struct FortifyUser {
    id: i64,
    two_factor_secret: Option<String>,
    two_factor_recovery_codes: Option<String>,
    two_factor_confirmed_at: Option<Timestamp>,
}

/// What a run did, and what it couldn't.
#[derive(Default)]
struct Run {
    totp: u64,
    recovery: u64,
    passkey: u64,
    already_imported: u64,
    skipped: Vec<String>,
    failed: Vec<String>,
    /// The passkeys that came across but the app refuses at sign in: the
    /// user each belongs to, by the algorithm it signs with, in the order
    /// they were met.
    refused: Vec<(String, Vec<i64>)>,
    /// Whether each user already had sign-in methods in Keyring when this
    /// run first came to them.
    in_keyring: HashMap<i64, bool>,
}

#[laravel::console::command]
impl Import {
    async fn handle(self, console: &mut Console) -> laravel::Result<u8> {
        if self.source != "fortify" {
            console.error("Only \"fortify\" can be imported for now.");

            return Ok(FAILURE);
        }

        if !matches!(self.fortify_confirm.as_deref(), None | Some("on" | "off")) {
            console.error("--fortify-confirm must be \"on\" or \"off\".");

            return Ok(FAILURE);
        }

        let config = config();
        let mut run = Run::default();
        let connection = db::default_connection()?;
        let table = self
            .table
            .clone()
            .unwrap_or_else(|| provider_table(&config).to_owned());

        // Every row is filed under the one type the provider's users have:
        // another table's users would be given someone else's ID.
        let filed = format!(
            "Importing from [{table}]: each authenticator is filed under [{}] and the row's ID, as the user provider's users are.",
            config.authenticatable_type
        );
        if table == provider_table(&config) {
            console.info(filed);
        } else {
            console.warn(format!(
                "{filed} [{table}] isn't the provider's table ([{}]), so make sure its IDs are the provider's users'.",
                provider_table(&config)
            ));
        }

        let has_two_factor = connection
            .schema()
            .has_column(table.clone(), "two_factor_secret")
            .await?
            && db::table(table.as_str())
                .filter(col("two_factor_secret").is_not_null())
                .exists()
                .await?;
        let has_passkeys = connection.schema().has_table("passkeys").await?
            && db::table("passkeys").exists().await?;

        // Users with authenticators of a factor the application doesn't
        // have can't sign in, as the PHP package's command refuses.
        let missing: Vec<String> = [
            (has_two_factor, Factor::Totp),
            (has_two_factor, Factor::Recovery),
            (has_passkeys, Factor::Passkey),
        ]
        .into_iter()
        .filter(|(found, factor)| *found && !config.registers(factor))
        .map(|(_, factor)| factor.key().to_owned())
        .collect();

        if !missing.is_empty() {
            console.error(format!(
                "Register {} in KeyringConfig::factors first. Users with authenticators for a factor Keyring doesn't have can't sign in.",
                missing.join(", ")
            ));

            return Ok(FAILURE);
        }

        if has_two_factor {
            let mut after = 0_i64;

            loop {
                let users: Vec<FortifyUser> = db::table(table.as_str())
                    .select([
                        "id",
                        "two_factor_secret",
                        "two_factor_recovery_codes",
                        "two_factor_confirmed_at",
                    ])
                    .filter(col("two_factor_secret").is_not_null() & col("id").gt(after))
                    .order_by(col("id").asc())
                    .limit(200)
                    .get()
                    .await?;

                let Some(last) = users.last().map(|user| user.id) else {
                    break;
                };

                for user in &users {
                    self.import_two_factor(&config, &mut run, user).await?;
                }

                after = last;
            }
        }

        if has_passkeys {
            passkeys::import(&config, &mut run, &table, self.dry_run).await?;
        }

        let refused = run.refused.iter().map(|(_, users)| users.len() as u64);

        detail(console, "Authenticator apps", run.totp);
        detail(console, "Recovery code sets", run.recovery);
        detail(console, "Passkeys", run.passkey);
        detail(console, "Passkeys refused at sign in", refused.sum());
        detail(console, "Already imported", run.already_imported);
        detail(console, "Skipped", run.skipped.len() as u64);
        detail(console, "Failed", run.failed.len() as u64);

        for issue in &run.skipped {
            console.warn(format!("Skipped {issue}"));
        }

        for issue in &run.failed {
            console.error(format!("Failed {issue}"));
        }

        for (algorithm, users) in &run.refused {
            console.warn(passkeys::refusal(&config, algorithm, users));
        }

        if self.dry_run {
            console.warn("Dry run: nothing was written.");
        }

        if !run.failed.is_empty() {
            console.error(
                "Some factors could not be imported. Sort them out before removing Fortify.",
            );

            return Ok(FAILURE);
        }

        Ok(SUCCESS)
    }
}

impl Import {
    async fn import_two_factor(
        &self,
        config: &KeyringConfig,
        run: &mut Run,
        user: &FortifyUser,
    ) -> laravel::Result<()> {
        let id = user.id;
        let owned = Owned::of(config, id).await?;

        // A stand-in is an import that failed before, still to be finished.
        if owned.unusable.is_empty() && owned.already_in_keyring(run, id, "fortify", "") {
            return Ok(());
        }

        if user.two_factor_confirmed_at.is_none() && !self.unconfirmed {
            match self.fortify_confirm.as_deref() {
                None => {
                    run.failed.push(format!(
                        "user {id}: its secret was never confirmed and Fortify's confirm option can't be read. Pass --fortify-confirm=on or --fortify-confirm=off."
                    ));

                    return Ok(());
                }
                Some("on") => {
                    run.skipped.push(format!(
                        "user {id}: its secret was never confirmed, so Fortify wasn't enforcing it. Pass --unconfirmed to import it anyway."
                    ));

                    return Ok(());
                }
                Some(_) => {}
            }
        }

        let (secret, codes) = match decrypted(user) {
            Ok(decrypted) => decrypted,
            Err(reason) => return self.fail_two_factor(config, run, &owned, id, reason).await,
        };

        // Fortify's codes are long enough to keep as keyed hashes (20
        // letters and digits, 119 random bits). Anything else in that
        // column would be too easy to guess stored that way, so the set
        // stays behind and the user makes a new one.
        let codes = if codes
            .iter()
            .all(|code| crate::login::recovery::accepts(code))
        {
            codes
        } else {
            run.skipped.push(format!(
                "the recovery codes of user {id}: they aren't the 20 letters and digits Fortify makes, and shorter codes are too easy to guess to store as Keyring does. Their authenticator app is imported, and they can make new codes"
            ));
            Vec::new()
        };

        run.totp += 1;
        run.recovery += u64::from(!codes.is_empty());

        if self.dry_run {
            return Ok(());
        }

        let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
        let recovery = match codes.is_empty() {
            true => None,
            false => crate::login::recovery::secret_for(&codes, &encrypter)?,
        };
        let kind = config.authenticatable_type.clone();
        let unusable = owned.unusable.clone();
        // Added when it was first confirmed, so a factor the user has had
        // for a while is established from the start. Fortify keeps no date
        // for its recovery codes, which came with it or since: they go by
        // the same. Without a confirmation (Fortify's "confirm" off) both
        // are added now.
        let since = user.two_factor_confirmed_at;

        // Together or not at all: a half import would be skipped next time.
        db::transaction(async move |_| {
            if !unusable.is_empty() {
                db::query!("DELETE FROM keyring_authenticators WHERE id IN ({...unusable})")
                    .delete()
                    .await?;
            }

            create(
                &kind,
                id,
                Created {
                    factor: "totp",
                    name: "Authenticator app",
                    secret: Some(&secret),
                    is_default: true,
                    confirmed_at: since,
                    created_at: since,
                    meta: json!({ "imported_from": "fortify" }),
                },
            )
            .await?;

            if let Some(recovery) = &recovery {
                create(
                    &kind,
                    id,
                    Created {
                        factor: "recovery",
                        name: "Recovery codes",
                        secret: Some(recovery),
                        is_default: false,
                        confirmed_at: None,
                        created_at: since,
                        meta: json!({ "imported_from": "fortify" }),
                    },
                )
                .await?;
            }

            Ok(())
        })
        .await
    }

    /// A confirmed authenticator without a secret can never be verified, so
    /// the user stays challenged instead of falling back to a password
    /// alone. A later import that can read the secret replaces it.
    async fn fail_two_factor(
        &self,
        config: &KeyringConfig,
        run: &mut Run,
        owned: &Owned,
        id: i64,
        reason: &str,
    ) -> laravel::Result<()> {
        run.failed.push(format!("user {id}: {reason}"));

        if self.dry_run || !owned.unusable.is_empty() {
            return Ok(());
        }

        create(
            &config.authenticatable_type,
            id,
            Created {
                factor: "totp",
                name: "Authenticator app",
                secret: None,
                is_default: false,
                confirmed_at: None,
                created_at: None,
                meta: json!({ "import_failed_from": "fortify" }),
            },
        )
        .await
    }
}

/// Fortify's secret and recovery codes, as Fortify encrypted them: with
/// the application key, PHP-serialized. The reason it fails, if it does.
fn decrypted(user: &FortifyUser) -> Result<(String, Vec<String>), &'static str> {
    const UNREADABLE: &str = "its two factor secret or recovery codes can't be decrypted";
    const UNEXPECTED: &str = "its two factor secret or recovery codes are in an unexpected format";

    let decrypt = |payload: &str| {
        laravel::crypt::decrypt_string(payload)
            .ok()
            .and_then(|serialized| unserialize_string(&serialized))
    };

    let secret = user
        .two_factor_secret
        .as_deref()
        .and_then(decrypt)
        .ok_or(UNREADABLE)?;
    let codes = match user.two_factor_recovery_codes.as_deref() {
        None => Value::Array(Vec::new()),
        Some(payload) => {
            let json = decrypt(payload).ok_or(UNREADABLE)?;
            serde_json::from_str(&json).map_err(|_| UNEXPECTED)?
        }
    };

    let codes = match codes {
        Value::Array(codes) => codes
            .into_iter()
            .map(|code| match code {
                Value::String(code) => Some(code),
                _ => None,
            })
            .collect::<Option<Vec<String>>>()
            .ok_or(UNEXPECTED)?,
        _ => return Err(UNEXPECTED),
    };

    if secret.is_empty() {
        return Err(UNEXPECTED);
    }

    Ok((secret, codes))
}

/// A string as PHP's `serialize()` writes one, `s:5:"hello";`, read back.
/// `None` for anything else, as PHP's `unserialize()` fails on it.
fn unserialize_string(serialized: &str) -> Option<String> {
    let rest = serialized.strip_prefix("s:")?;
    let (length, rest) = rest.split_once(':')?;
    let length: usize = length.parse().ok()?;
    let rest = rest.strip_prefix('"')?;
    let value = rest.get(..length)?;

    (rest.get(length..)? == "\";").then(|| value.to_owned())
}

/// The user's sign-in methods in Keyring, as the import reads them.
struct Owned {
    /// Those an import that failed left in the way, to be replaced.
    unusable: Vec<String>,
    /// The `meta` of the rest.
    others: Vec<Map<String, Value>>,
}

impl Owned {
    async fn of(config: &KeyringConfig, id: i64) -> laravel::Result<Self> {
        let kind = &config.authenticatable_type;
        let rows = db::query!(
            "SELECT id, meta FROM keyring_authenticators
            WHERE authenticatable_type = {kind} AND authenticatable_id = {id}"
        )
        .select()
        .await?;

        let mut owned = Self {
            unusable: Vec::new(),
            others: Vec::new(),
        };

        for row in &rows {
            let meta = match row.try_get::<Option<Value>>("meta")? {
                Some(Value::Object(meta)) => meta,
                _ => Map::new(),
            };

            match meta.get("import_failed_from") {
                Some(Value::String(from)) if from == "fortify" => {
                    owned.unusable.push(row.try_get("id")?);
                }
                Some(Value::Null) | None => owned.others.push(meta),
                Some(_) => {}
            }
        }

        Ok(owned)
    }

    /// Whether the user had sign-in methods in Keyring before this run,
    /// other than a failed import's stand-in. Once they have, what they
    /// have is theirs: importing again would bring back a factor they
    /// removed, or a second set of recovery codes, including ones already
    /// spent. What this run itself added doesn't count: the first time it
    /// comes to a user decides, so a user's passkeys come across along with
    /// the authenticator app imported a moment before.
    ///
    /// Something left out is said so, prefixed with `what`. A `source`
    /// imported before is counted as already imported, while one a past
    /// run brought nothing from is listed as skipped: it failed then, or
    /// the user removed it since, and nothing here can tell which.
    fn already_in_keyring(&self, run: &mut Run, id: i64, source: &str, what: &str) -> bool {
        if !*run
            .in_keyring
            .entry(id)
            .or_insert_with(|| !self.others.is_empty())
        {
            return false;
        }

        let imported_from = |meta: &Map<String, Value>| {
            meta.get("imported_from")
                .filter(|from| !from.is_null())
                .cloned()
        };

        if self
            .others
            .iter()
            .any(|meta| imported_from(meta) == Some(json!(source)))
        {
            run.already_imported += 1;
        } else {
            let reason = if self.others.iter().any(|meta| imported_from(meta).is_some()) {
                "an earlier import left this out, or they removed it since, so it stays out. Add it again in the app if it should be there"
            } else {
                "they already have sign-in methods in Keyring, so Fortify's are left out"
            };
            let issue = format!("{what}user {id}: {reason}");

            if !run.skipped.contains(&issue) {
                run.skipped.push(issue);
            }
        }

        true
    }
}

/// An authenticator to store.
struct Created<'a> {
    factor: &'a str,
    name: &'a str,
    secret: Option<&'a str>,
    is_default: bool,
    /// When it was confirmed: now, unless given.
    confirmed_at: Option<Timestamp>,
    /// When it was added: now, unless given.
    created_at: Option<Timestamp>,
    meta: Value,
}

async fn create(kind: &str, user: i64, created: Created<'_>) -> laravel::Result<()> {
    let id = laravel::str::ulid().to_string().to_lowercase();
    let now = crate::time::now();
    let stored = |time: Option<Timestamp>| time.map_or(now, crate::time::stored);
    let (confirmed_at, created_at) = (stored(created.confirmed_at), stored(created.created_at));
    let secret = created
        .secret
        .map(laravel::crypt::encrypt_string)
        .transpose()?;
    let (factor, name, is_default, meta) = (
        created.factor,
        created.name,
        created.is_default,
        created.meta,
    );

    db::query!(
        "INSERT INTO keyring_authenticators
            (id, authenticatable_type, authenticatable_id, factor, name, secret, meta, is_default,
                confirmed_at, created_at, updated_at)
        VALUES ({id}, {kind}, {user}, {factor}, {name}, {secret}, {meta}, {is_default},
            {confirmed_at}, {created_at}, {now})"
    )
    .insert()
    .await?;

    Ok(())
}

/// A line of the summary: what, and how many.
fn detail(console: &mut Console, label: &str, count: u64) {
    let count = count.to_string();
    let dots = 60_usize
        .saturating_sub(label.len() + count.len() + 2)
        .max(3);

    console.line(format!("  {label} {} {count}", ".".repeat(dots)));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_serialized_string_is_read_back() {
        assert_eq!(
            unserialize_string("s:5:\"hello\";").as_deref(),
            Some("hello")
        );
        assert_eq!(unserialize_string("s:0:\"\";").as_deref(), Some(""));
        assert_eq!(unserialize_string("s:2:\"é\";").as_deref(), Some("é"));
        assert_eq!(unserialize_string("hello"), None);
        assert_eq!(unserialize_string("s:6:\"hello\";"), None);
        assert_eq!(unserialize_string("i:5;"), None);
    }
}
