//! The little of CBOR that passkeys need read as the PHP and Go packages
//! read it, where serde_cbor_2 reads more: a map with a key in it twice,
//! which serde_cbor_2 reads as its last, and the authenticator data's
//! shape, which webauthn-rs-core reads for itself. cbor-php refuses a map
//! with a key in it twice at any depth, and so does the Go module.
//!
//! Like serde_cbor_2 (without its `tags` feature) and the Go module, a
//! tagged value is read as its content, except where the ML-DSA reader
//! looks for tags itself.

use std::collections::HashSet;

use serde::Deserialize;
use serde_cbor_2::Value as Cbor;

/// How deep arrays, maps and tags may nest below the value they start in,
/// as the Go module's decoder and the PHP package's `CborDepth` allow. A
/// COSE key or an attestation object needs a handful.
pub(crate) const MAX_DEPTH: usize = 16;

/// Whether `data` is one CBOR value and nothing after it, nested no deeper
/// than [`MAX_DEPTH`], with no map in it, at any depth, that has a key in
/// it twice.
pub(crate) fn each_key_once(data: &[u8]) -> bool {
    walk(data, 0) == Some(data.len())
}

/// How long the map at the start of `data` is, when it's one (or a tagged
/// one), nested no deeper than [`MAX_DEPTH`], with no key in it twice at
/// any depth.
pub(crate) fn one_map(data: &[u8]) -> Option<usize> {
    let length = walk(data, 0)?;

    matches!(
        serde_cbor_2::from_slice::<Cbor>(data.get(..length)?),
        Ok(Cbor::Map(_))
    )
    .then_some(length)
}

/// Whether authenticator data has the shape the PHP and Go packages read:
/// the relying party's hash, the flags and the count; then, when the flags
/// say so, the attested credential data, whose public key is one map; then,
/// when the flags say so, the extensions, one map; and nothing after them.
/// No map in it has a key in it twice.
pub(crate) fn authenticator_data(data: &[u8]) -> bool {
    let shape = || -> Option<()> {
        let flags = *data.get(32)?;
        let mut rest = data.get(37..)?;

        if flags & 0x40 != 0 {
            let length = usize::from(u16::from_be_bytes([*rest.get(16)?, *rest.get(17)?]));
            rest = rest.get(18 + length..)?;
            rest = rest.get(one_map(rest)?..)?;
        }

        if flags & 0x80 != 0 {
            rest = rest.get(one_map(rest)?..)?;
        }

        rest.is_empty().then_some(())
    };

    shape().is_some()
}

/// One of a CBOR map's entries, and whether its label or value was tagged:
/// serde_cbor_2 reads a tagged value as its content, without saying so.
pub(crate) struct Entry {
    pub label: Cbor,
    pub value: Cbor,
    pub tagged: bool,
}

/// A CBOR map's entries in the order they came, a label that's there twice
/// included, when `map` is one untagged map and nothing after it.
pub(crate) fn entries(map: &[u8]) -> Option<Vec<Entry>> {
    let (&head, mut rest) = map.split_first()?;
    if head >> 5 != 5 {
        return None;
    }
    let count = match head & 0x1f {
        count @ 0..=23 => Some(u64::from(count)),
        size @ 24..=27 => {
            let (count, after) = rest.split_at_checked(1 << (size - 24))?;
            rest = after;
            Some(number(count))
        }
        31 => None,
        _ => return None,
    };

    // One value, and whether it was tagged, with `rest` moved past it.
    let item = |rest: &mut &[u8]| -> Option<(Cbor, bool)> {
        let tagged = *rest.first()? >> 5 == 6;
        let mut deserializer = serde_cbor_2::Deserializer::from_slice(rest);
        let value = Cbor::deserialize(&mut deserializer).ok()?;
        *rest = rest.get(deserializer.byte_offset()..)?;

        Some((value, tagged))
    };

    let mut entries = Vec::new();
    loop {
        match count {
            Some(count) if entries.len() as u64 == count => break,
            None if rest.first() == Some(&0xff) => {
                rest = &rest[1..];
                break;
            }
            _ => {}
        }

        let (label, label_tagged) = item(&mut rest)?;
        let (value, value_tagged) = item(&mut rest)?;
        entries.push(Entry {
            label,
            value,
            tagged: label_tagged || value_tagged,
        });
    }

    rest.is_empty().then_some(entries)
}

/// How long the CBOR value at the start of `data` is, `depth` levels down,
/// when it's well formed, nests no deeper than [`MAX_DEPTH`] (an array's
/// items, a map's keys and values and a tag's content are a level down),
/// and has no map in it with a key in it twice.
fn walk(data: &[u8], depth: usize) -> Option<usize> {
    if depth > MAX_DEPTH {
        return None;
    }

    let (&head, _) = data.split_first()?;
    let (major, info) = (head >> 5, head & 0x1f);
    let indefinite = info == 31;
    let (argument, mut at) = match info {
        0..=23 => (u64::from(info), 1),
        24..=27 => {
            let width = 1 << (info - 24);
            (number(data.get(1..1 + width)?), 1 + width)
        }
        31 if (2..=5).contains(&major) => (0, 1),
        _ => return None,
    };

    // The items of an array or map, `count` of them or up to a break.
    let each = |count: u64, at: &mut usize, item: &mut dyn FnMut(&mut usize) -> Option<()>| {
        let mut taken = 0;
        loop {
            if indefinite {
                if *data.get(*at)? == 0xff {
                    *at += 1;
                    return Some(());
                }
            } else if taken == count {
                return Some(());
            }
            item(at)?;
            taken += 1;
        }
    };

    match major {
        0 | 1 => Some(at),
        2 | 3 if indefinite => {
            // Chunks of the same major type, each of a definite length.
            each(0, &mut at, &mut |at| {
                let chunk = data.get(*at..)?;
                if chunk.first()? >> 5 != major || chunk.first()? & 0x1f == 31 {
                    return None;
                }
                // A chunk isn't a level down.
                *at += walk(chunk, depth)?;
                Some(())
            })?;
            Some(at)
        }
        2 | 3 => {
            let end = at.checked_add(usize::try_from(argument).ok()?)?;
            data.get(at..end)?;
            Some(end)
        }
        4 => {
            each(argument, &mut at, &mut |at| {
                *at += walk(data.get(*at..)?, depth + 1)?;
                Some(())
            })?;
            Some(at)
        }
        5 => {
            let mut seen = HashSet::new();
            each(argument, &mut at, &mut |at| {
                let start = *at;
                *at += walk(data.get(*at..)?, depth + 1)?;
                if !seen.insert(same_as(&data[start..*at])?) {
                    return None;
                }
                *at += walk(data.get(*at..)?, depth + 1)?;
                Some(())
            })?;
            Some(at)
        }
        6 => Some(at + walk(data.get(at..)?, depth + 1)?),
        // A simple value in the byte after the head is 32 or over, as RFC
        // 8949, cbor-php and the Go module have it.
        _ if info == 24 && argument < 32 => None,
        _ => Some(at),
    }
}

/// Where a map key lands in the PHP array cbor-php normalizes a map to,
/// as the Go module's `keyIdentity`: an integer, text or bytes by what they
/// read as (1 and "1" alike, "01" apart), anything else by its encoding.
fn same_as(key: &[u8]) -> Option<Vec<u8>> {
    Some(match serde_cbor_2::from_slice::<Cbor>(key).ok()? {
        Cbor::Integer(number) => number.to_string().into_bytes(),
        Cbor::Text(text) => text.into_bytes(),
        Cbor::Bytes(bytes) => bytes,
        _ => [&[0], key].concat(),
    })
}

/// A big-endian unsigned number.
fn number(bytes: &[u8]) -> u64 {
    bytes
        .iter()
        .fold(0, |number, byte| number << 8 | u64::from(*byte))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_twice_in_any_map_at_any_depth_is_refused() {
        for (what, data, once) in [
            ("an empty map", &b"\xa0"[..], true),
            ("two keys", b"\xa2\x01\x02\x03\x04", true),
            ("one key twice", b"\xa2\x01\x02\x01\x04", false),
            ("1 and \"1\"", b"\xa2\x01\x02\x61\x31\x04", false),
            ("1 and \"01\"", b"\xa2\x01\x02\x62\x30\x31\x04", true),
            ("text and the same bytes", b"\xa2\x61a\x01\x41a\x02", false),
            ("1 and 1 tagged", b"\xa2\x01\x02\xc6\x01\x04", false),
            (
                "twice in a map in a map",
                b"\xa1\x01\xa2\x02\x03\x02\x03",
                false,
            ),
            (
                "twice in a map in an array",
                b"\x81\xa2\x02\x03\x02\x03",
                false,
            ),
            ("twice in a tagged map", b"\xc6\xa2\x02\x03\x02\x03", false),
            (
                "twice in an indefinite map",
                b"\xbf\x01\x02\x01\x02\xff",
                false,
            ),
            ("an indefinite map", b"\xbf\x01\x02\x03\x04\xff", true),
            ("in two maps apart", b"\x82\xa1\x01\x02\xa1\x01\x02", true),
            ("an indefinite byte string", b"\x5f\x41a\x41b\xff", true),
            (
                "an indefinite byte string with a text chunk",
                b"\x5f\x41a\x61b\xff",
                false,
            ),
            (
                "floats and simple values",
                b"\x83\xf9\x3c\x00\xf8\x20\xf5",
                true,
            ),
            (
                "a simple value under 32 in the next byte",
                b"\xf8\x14",
                false,
            ),
            ("cut short", b"\xa2\x01\x02\x03", false),
            ("a byte after it", b"\xa0\x00", false),
            ("a break where a value should be", b"\xff", false),
        ] {
            assert_eq!(each_key_once(data), once, "{what}");
        }
    }

    /// An array in an array, `levels` deep, with 0 in the innermost.
    fn nested(levels: usize) -> Vec<u8> {
        [vec![0x81; levels], vec![0]].concat()
    }

    #[test]
    fn cbor_nested_deeper_than_the_go_module_and_php_package_read_is_refused() {
        assert_eq!(MAX_DEPTH, 16);

        for (what, data, taken) in [
            ("16 levels", nested(16), true),
            ("17 levels", nested(17), false),
            // A map's keys and values, and a tag's content, are a level down.
            (
                "a map's value 16 levels down",
                [vec![0xa1, 0], nested(15)].concat(),
                true,
            ),
            (
                "a map's value 17 levels down",
                [vec![0xa1, 0], nested(16)].concat(),
                false,
            ),
            (
                "a map's key 17 levels down",
                [vec![0xa1], nested(16), vec![0]].concat(),
                false,
            ),
            (
                "a tag's content 16 levels down",
                [vec![0xc6], nested(15)].concat(),
                true,
            ),
            (
                "a tag's content 17 levels down",
                [vec![0xc6], nested(16)].concat(),
                false,
            ),
            // An indefinite string's chunks aren't a level down.
            (
                "a chunked string 16 levels down",
                [vec![0x9f; 16], b"\x5f\x41a\xff".to_vec(), vec![0xff; 16]].concat(),
                true,
            ),
        ] {
            assert_eq!(each_key_once(&data), taken, "{what}");
        }

        // The key and the extensions in authenticator data are each read
        // from where they start.
        let fixed = |flags: u8| [vec![0; 32], vec![flags], vec![0; 4]].concat();
        let key = |levels| [vec![0xa1, 0x01], nested(levels)].concat();
        let attested = |key: Vec<u8>| [vec![0; 16], vec![0, 2, 9, 9], key].concat();
        assert!(authenticator_data(
            &[fixed(0xc1), attested(key(15)), key(15)].concat()
        ));
        assert!(!authenticator_data(
            &[fixed(0xc1), attested(key(16)), key(15)].concat()
        ));
        assert!(!authenticator_data(
            &[fixed(0xc1), attested(key(15)), key(16)].concat()
        ));
    }

    #[test]
    fn authenticator_data_has_nothing_but_what_its_flags_say() {
        let fixed = |flags: u8| [vec![0; 32], vec![flags], vec![0; 4]].concat();
        let attested = |key: &[u8]| [vec![0; 16], vec![0, 2, 9, 9], key.to_vec()].concat();

        assert!(authenticator_data(&fixed(0x01)));
        assert!(!authenticator_data(&fixed(0x01)[..36]));
        assert!(!authenticator_data(&[fixed(0x01), vec![0]].concat()));

        // Extensions, a map, only with their flag.
        assert!(authenticator_data(
            &[fixed(0x81), vec![0xa1, 0x01, 0x02]].concat()
        ));
        assert!(!authenticator_data(&fixed(0x81)));
        assert!(!authenticator_data(&[fixed(0x01), vec![0xa0]].concat()));
        assert!(!authenticator_data(&[fixed(0x81), vec![0x80]].concat()));
        assert!(!authenticator_data(
            &[fixed(0x81), vec![0xa2, 0x01, 0x02, 0x01, 0x02]].concat()
        ));
        assert!(!authenticator_data(
            &[fixed(0x81), vec![0xa0, 0x00]].concat()
        ));

        // A key, a map, then the extensions only with their flag.
        let key = [0xa2, 0x01, 0x02, 0x03, 0x26];
        assert!(authenticator_data(&[fixed(0x41), attested(&key)].concat()));
        assert!(authenticator_data(
            &[fixed(0xc1), attested(&key), vec![0xa0]].concat()
        ));
        // A tagged key is read as its content.
        assert!(authenticator_data(
            &[fixed(0x41), attested(&[&[0xc6], &key[..]].concat())].concat()
        ));
        assert!(!authenticator_data(
            &[fixed(0x41), attested(&key), vec![0xa0]].concat()
        ));
        assert!(!authenticator_data(
            &[fixed(0x41), attested(&[0x80])].concat()
        ));
        assert!(!authenticator_data(
            &[fixed(0x41), attested(&[0xa2, 0x01, 0x02, 0x01, 0x02])].concat()
        ));
        assert!(!authenticator_data(
            &[fixed(0x41), vec![0; 16], vec![0, 2, 9]].concat()
        ));
    }

    #[test]
    fn entries_keep_each_one_and_say_which_were_tagged() {
        let read = entries(b"\xa3\x01\x02\xc6\x03\x04\x01\xc6\x05").unwrap();

        assert_eq!(
            read.iter()
                .map(|entry| (entry.label.clone(), entry.value.clone(), entry.tagged))
                .collect::<Vec<_>>(),
            vec![
                (Cbor::Integer(1), Cbor::Integer(2), false),
                (Cbor::Integer(3), Cbor::Integer(4), true),
                (Cbor::Integer(1), Cbor::Integer(5), true),
            ]
        );
        assert!(entries(b"\xc6\xa0").is_none());
        assert!(entries(b"\x80").is_none());
        assert!(entries(b"\xa0\x00").is_none());
    }
}
