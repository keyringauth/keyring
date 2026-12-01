//! Reserved addresses, as the PHP package's `ReservedAddresses`: while an
//! email change can still be undone, the address it replaced stays with its
//! owner. If someone else could take it meanwhile, the owner's "this wasn't
//! me" link would have nowhere to put it back.
//!
//! The address is kept encrypted, with a keyed hash of it beside it to find
//! it by, `previous_value_hash`, made as the PHP package's
//! `PendingChange::lookupHash()` makes it: the address normalised as a
//! username, then folded as the loosest database collation would compare
//! it (without accents, case, width, spaces or characters that don't show,
//! and a run of "s" as one), then HMAC-SHA256 with a key derived from the
//! application key for `keyring:reserved-addresses`. So a lookalike that a
//! unique index would refuse, such as "tàylor@example.com" for
//! "taylor@example.com", is held too, and a reservation either side made is
//! found by the other.
//!
//! The PHP package folds with Laravel's `Str::transliterate()`. That's
//! ported as a table of what it does to Latin (IPA and the combining marks
//! among them), Greek and Cyrillic letters, general punctuation and the
//! characters that don't show (`fold_table.rs`, which
//! `tools/fold-table/generate.php` writes), which covers what NFKD doesn't
//! take apart. Any other character, such as Chinese or Japanese, is kept,
//! lowercased, where the PHP package transliterates it or drops it, so an
//! address with one only matches the same address, and a reservation made
//! on one side isn't found on the other (see the README).

use laravel::db;
use unicode_normalization::UnicodeNormalization;
use unicode_normalization::char::is_combining_mark;

use super::fold_table::TABLE;
use crate::account::Account;
use crate::config::KeyringConfig;
use crate::login::normalise_username;
use crate::sessions::keyed_hash;

/// The keyed hash's purpose, the PHP package's `KeyedHash::RESERVED_ADDRESSES`.
const PURPOSE: &str = "reserved-addresses";

/// A value as the loosest database would compare it, as the PHP package's
/// `Collation::fold()`.
pub(crate) fn fold(value: &str) -> String {
    let mut folded = String::with_capacity(value.len());

    for character in value.nfkd() {
        if character.is_ascii() {
            if !character.is_ascii_whitespace() && !character.is_ascii_control() {
                folded.push(character.to_ascii_lowercase());
            }
            continue;
        }

        match replacement(character) {
            Some(replaced) => folded.push_str(replaced),
            None if is_combining_mark(character)
                || character.is_whitespace()
                || character.is_control()
                || hidden(character) => {}
            None => folded.extend(character.to_lowercase()),
        }
    }

    // A collation may take "ss" for "ß", so a run of "s" counts as one.
    let mut squeezed = String::with_capacity(folded.len());
    for character in folded.chars() {
        if !(character == 's' && squeezed.ends_with('s')) {
            squeezed.push(character);
        }
    }

    squeezed
}

/// What the table folds a character to, when it's one the table lists.
fn replacement(character: char) -> Option<&'static str> {
    let code = u32::from(character);
    let at = TABLE.partition_point(|(_, last, _)| *last < code);

    TABLE
        .get(at)
        .filter(|(first, _, _)| *first <= code)
        .map(|(_, _, replaced)| *replaced)
}

/// Characters outside the table that PCRE's `\p{C}` takes out: private use
/// and the tags.
fn hidden(character: char) -> bool {
    matches!(
        u32::from(character),
        0xE000..=0xF8FF | 0xE0000..=0xE007F | 0xF0000..=0x10FFFF
    )
}

/// An address as reservations are kept and found by: normalised as a
/// username, then folded, as the PHP package's `PendingChange::fold()`.
fn folded_address(address: &str) -> String {
    fold(&normalise_username(address))
}

/// The keyed hash `previous_value_hash` keeps, made with the current key.
pub(crate) fn lookup_hash(address: &str) -> laravel::Result<String> {
    candidates(address)?
        .into_iter()
        .next()
        .ok_or_else(|| laravel::Error::msg("the application has no key"))
}

/// The keyed hash with the current key and every previous one, so a
/// reservation made before the key was rotated is still found.
fn candidates(address: &str) -> laravel::Result<Vec<String>> {
    let encrypter = laravel::crypt::Encrypter::from_config(&laravel::config().app)?;
    let folded = folded_address(address);

    Ok(encrypter
        .keys()
        .map(|key| keyed_hash(key, PURPOSE, &folded))
        .collect())
}

/// Whether the address is held for someone other than `except`, as the PHP
/// package's `ReservedAddresses::has()`: an applied email change that can
/// still be undone replaced it.
pub(crate) async fn held(
    address: &str,
    except: Option<&Account>,
    config: &KeyringConfig,
) -> laravel::Result<bool> {
    let hashes = candidates(address)?;
    let (attribute, now) = (&config.email, crate::time::now());

    let found = match except {
        Some(account) => {
            let (kind, id) = (&account.kind, account.id);

            db::query!(
                "SELECT COUNT(*) FROM keyring_pending_changes
                WHERE attribute = {attribute} AND previous_value_hash IN ({...hashes})
                    AND applied_at IS NOT NULL AND cancelled_at IS NULL AND reverted_at IS NULL
                    AND revertable_until > {now}
                    AND NOT (authenticatable_type = {kind} AND authenticatable_id = {id})"
            )
            .scalar::<i64>()
            .await?
        }
        None => {
            db::query!(
                "SELECT COUNT(*) FROM keyring_pending_changes
            WHERE attribute = {attribute} AND previous_value_hash IN ({...hashes})
                AND applied_at IS NOT NULL AND cancelled_at IS NULL AND reverted_at IS NULL
                AND revertable_until > {now}"
            )
            .scalar::<i64>()
            .await?
        }
    };

    Ok(found.unwrap_or(0) > 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn addresses_fold_as_the_php_package_folds_them() {
        // Each made by the PHP package's `PendingChange::fold()`.
        for (address, folded) in [
            ("Taylor@Example.com", "taylor@example.com"),
            ("tàylor@example.com", "taylor@example.com"),
            ("TÀYLOR@EXAMPLE.COM", "taylor@example.com"),
            ("klauß@example.com", "klaus@example.com"),
            ("klauss@example.com", "klaus@example.com"),
            ("jürgen@ｅｘａｍｐｌｅ.com", "jurgen@example.com"),
            ("zero\u{200B}width@example.com", "zerowidth@example.com"),
            ("Ξενία@example.gr", "xenia@example.gr"),
            ("Øyvind.Ærø@example.no", "oyvind.aero@example.no"),
            ("ﬁona@example.com", "fiona@example.com"),
            ("łukasz@example.pl", "lukasz@example.pl"),
            ("Борис@example.ru", "boris@example.ru"),
            // Lowercased first, so each uppercase letter's lowercase has
            // to fold as PHP folds it.
            ("Ɓob@example.com", "bob@example.com"),
            ("Ələ@example.az", "@l@@example.az"),
            ("Ɛric@example.com", "eric@example.com"),
            ("Ⱥnna@example.com", "anna@example.com"),
        ] {
            assert_eq!(folded_address(address), folded, "{address}");
        }
    }

    #[test]
    fn the_lookup_hash_is_the_php_packages() {
        // hash_hmac('sha256', 'taylor@example.com', hash_hkdf('sha256', $key,
        // 32, 'keyring:reserved-addresses')), by PHP.
        assert_eq!(
            keyed_hash(
                b"0123456789abcdef0123456789abcdef",
                PURPOSE,
                &folded_address("Tàylor@Example.com ")
            ),
            "e2b6850998d26eb4537448ff9478b83bbc962a03ae07c3fd5320257e9fa6e4d4"
        );
    }

    #[test]
    fn the_table_is_sorted_and_its_ranges_apart() {
        for pair in TABLE.windows(2) {
            assert!(pair[0].0 <= pair[0].1 && pair[0].1 < pair[1].0);
        }
    }
}
