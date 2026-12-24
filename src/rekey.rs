//! Cryptography for moving entries and their attachments to per-item keys.
//!
//! `keys` is always the key of the vault owning the entry (the user key or an
//! organization key), and `entry_key` the entry's wrapped per-item key, if it
//! has one. The "target" key of an entry is its per-item key, or `keys` when
//! it has none: that is the key clients use to open its attachments.

use crate::prelude::*;

use rand::Rng as _;
use sha2::Digest as _;
use zeroize::Zeroize as _;

const KEY_LEN: usize = 64;
const IV_LEN: usize = 16;
const MAC_LEN: usize = 32;
const FILE_TYPE: u8 = 2;

/// A value re-encrypted under the target key of its entry.
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Rewrapped {
    /// Whether the value already opened with the target key.
    pub current: bool,
    /// Digest of the plaintext, to compare values without revealing them.
    pub digest: String,
    pub value: String,
}

/// An attachment file under its own key, wrapped with the target key.
#[derive(serde::Serialize, serde::Deserialize, Clone)]
pub struct RewrappedFile {
    /// Whether the file already opened through the target key.
    pub current: bool,
    /// Digest of the plaintext file.
    pub digest: String,
    /// The wrapped file key: a new one if the file had none.
    pub key: String,
    /// The encrypted file, base64 encoded: re-encrypted if the file had no
    /// key, otherwise unchanged.
    pub data: String,
}

impl std::fmt::Debug for RewrappedFile {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RewrappedFile")
            .field("current", &self.current)
            .finish_non_exhaustive()
    }
}

fn digest(plaintext: &[u8]) -> String {
    crate::base64::encode(sha2::Sha256::digest(plaintext))
}

/// Generates a per-item key, returned both usable and wrapped with `keys`.
pub fn generate_item_key(
    keys: &crate::locked::Keys,
) -> Result<(crate::locked::Keys, String)> {
    let mut raw = crate::locked::Vec::new();
    raw.extend(std::iter::repeat_n(0, KEY_LEN));
    rand::rng().fill_bytes(raw.data_mut());
    let wrapped = crate::cipherstring::CipherString::encrypt_symmetric(
        keys,
        raw.data(),
    )?
    .to_string();
    Ok((crate::locked::Keys::new(raw), wrapped))
}

fn unwrap_key(
    keys: &crate::locked::Keys,
    wrapped: &str,
) -> Result<crate::locked::Keys> {
    let raw = crate::cipherstring::CipherString::new(wrapped)?
        .decrypt_locked_symmetric(keys)?;
    // the buffer keeps the cipher padding, so it is longer than the key
    if raw.data().len() < KEY_LEN {
        return Err(Error::InvalidCipherString {
            reason: "wrapped key is too short".to_string(),
        });
    }
    Ok(crate::locked::Keys::new(raw))
}

fn looks_encrypted(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() > 2
        && bytes[0].is_ascii_digit()
        && bytes[1] == b'.'
        && value.contains('|')
}

fn reencrypt_strings(
    value: &mut serde_json::Value,
    from: &crate::locked::Keys,
    to: &crate::locked::Keys,
) -> Result<()> {
    match value {
        serde_json::Value::String(s) if looks_encrypted(s) => {
            let mut plaintext = crate::cipherstring::CipherString::new(s)?
                .decrypt_symmetric(from, None)?;
            let encrypted =
                crate::cipherstring::CipherString::encrypt_symmetric(
                    to, &plaintext,
                );
            plaintext.zeroize();
            *s = encrypted?.to_string();
        }
        serde_json::Value::Array(values) => {
            for value in values {
                reencrypt_strings(value, from, to)?;
            }
        }
        serde_json::Value::Object(map) => {
            for value in map.values_mut() {
                reencrypt_strings(value, from, to)?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// The checksum official clients expect next to a URI, before encryption.
/// They hide a URI of an entry with a per-item key unless it is right.
pub fn uri_checksum(uri: &[u8]) -> String {
    digest(uri)
}

/// What [`add_uri_checksums`] found.
#[derive(
    serde::Serialize, serde::Deserialize, Debug, Clone, Copy, Default,
)]
pub struct UriChecksums {
    /// URIs that had no checksum and were given one.
    pub added: usize,
    /// URIs whose checksum does not match, which are left as they are.
    pub wrong: usize,
}

fn decrypt_string(
    value: &str,
    keys: &crate::locked::Keys,
) -> Result<Vec<u8>> {
    crate::cipherstring::CipherString::new(value)?
        .decrypt_symmetric(keys, None)
}

/// Gives every login URI of a cipher that lacks a checksum one, encrypted
/// with the cipher's current key.
pub fn add_uri_checksums(
    cipher: &mut serde_json::Value,
    keys: &crate::locked::Keys,
) -> Result<UriChecksums> {
    let item_keys = cipher
        .get("key")
        .and_then(serde_json::Value::as_str)
        .map(|key| unwrap_key(keys, key))
        .transpose()?;
    let target = item_keys.as_ref().unwrap_or(keys);
    let mut res = UriChecksums::default();

    let uris = cipher
        .get_mut("login")
        .and_then(|login| login.get_mut("uris"))
        .and_then(serde_json::Value::as_array_mut);
    for uri in uris.into_iter().flatten() {
        let Some(map) = uri.as_object_mut() else {
            continue;
        };
        let Some(encrypted) =
            map.get("uri").and_then(serde_json::Value::as_str)
        else {
            continue;
        };
        let mut plaintext = decrypt_string(encrypted, target)?;
        let expected = uri_checksum(&plaintext);
        plaintext.zeroize();

        if let Some(checksum) = map
            .get("uriChecksum")
            .and_then(serde_json::Value::as_str)
            .filter(|checksum| !checksum.is_empty())
        {
            let matches = decrypt_string(checksum, target)
                .is_ok_and(|checksum| checksum == expected.as_bytes());
            if !matches {
                res.wrong += 1;
            }
        } else {
            let encrypted =
                crate::cipherstring::CipherString::encrypt_symmetric(
                    target,
                    expected.as_bytes(),
                )?;
            map.insert(
                "uriChecksum".to_string(),
                encrypted.to_string().into(),
            );
            res.added += 1;
        }
    }

    Ok(res)
}

/// Gives a cipher, as returned by the server, a per-item key.
///
/// Every encrypted string in it is re-encrypted, including ones rbw does not
/// otherwise know about. URIs without a checksum get one. Attachments are not touched.
pub fn rekey_cipher(
    cipher: &mut serde_json::Value,
    keys: &crate::locked::Keys,
) -> Result<()> {
    if cipher.get("key").is_none_or(serde_json::Value::is_null)
        && add_uri_checksums(cipher, keys)?.wrong > 0
    {
        return Err(Error::InvalidCipherString {
            reason: "a URI checksum does not match".to_string(),
        });
    }
    let Some(map) = cipher.as_object_mut() else {
        return Err(Error::InvalidCipherString {
            reason: "cipher is not an object".to_string(),
        });
    };
    if map.get("key").is_some_and(|key| !key.is_null()) {
        return Err(Error::InvalidCipherString {
            reason: "entry already has an individual encryption key"
                .to_string(),
        });
    }
    let (item_keys, wrapped) = generate_item_key(keys)?;
    for (name, value) in map.iter_mut() {
        // `data` is a server-side copy of the other fields
        if name != "attachments" && name != "data" {
            reencrypt_strings(value, keys, &item_keys)?;
        }
    }
    map.insert("key".to_string(), wrapped.into());
    Ok(())
}

/// Re-encrypts attachment file names and file keys under the target key.
/// `None` marks a value that neither the target key nor `keys` can open.
pub fn rewrap(
    keys: &crate::locked::Keys,
    entry_key: Option<&str>,
    values: &[String],
) -> Result<Vec<Option<Rewrapped>>> {
    let item_keys = entry_key.map(|key| unwrap_key(keys, key)).transpose()?;
    let target = item_keys.as_ref().unwrap_or(keys);
    values
        .iter()
        .map(|value| {
            let Ok(parsed) = crate::cipherstring::CipherString::new(value)
            else {
                return Ok(None);
            };
            let (current, mut plaintext) =
                match parsed.decrypt_symmetric(target, None) {
                    Ok(plaintext) => (true, plaintext),
                    Err(_) => match parsed.decrypt_symmetric(keys, None) {
                        Ok(plaintext) => (false, plaintext),
                        Err(_) => return Ok(None),
                    },
                };
            let res = Rewrapped {
                current,
                digest: digest(&plaintext),
                value: crate::cipherstring::CipherString::encrypt_symmetric(
                    target, &plaintext,
                )?
                .to_string(),
            };
            plaintext.zeroize();
            Ok(Some(res))
        })
        .collect()
}

fn decrypt_file(data: &[u8], keys: &crate::locked::Keys) -> Option<Vec<u8>> {
    if data.len() <= 1 + IV_LEN + MAC_LEN || data[0] != FILE_TYPE {
        return None;
    }
    let (iv, rest) = data[1..].split_at(IV_LEN);
    let (mac, ciphertext) = rest.split_at(MAC_LEN);
    crate::cipherstring::CipherString::Symmetric {
        iv: iv.to_vec(),
        ciphertext: ciphertext.to_vec(),
        mac: Some(mac.to_vec()),
    }
    .decrypt_symmetric(keys, None)
    .ok()
}

/// Encrypts a file in the attachment format used by Bitwarden.
pub fn encrypt_file(
    plaintext: &[u8],
    keys: &crate::locked::Keys,
) -> Result<Vec<u8>> {
    let crate::cipherstring::CipherString::Symmetric {
        iv,
        ciphertext,
        mac: Some(mac),
    } = crate::cipherstring::CipherString::encrypt_symmetric(
        keys, plaintext,
    )?
    else {
        return Err(Error::InvalidCipherString {
            reason: "symmetric encryption returned no mac".to_string(),
        });
    };
    Ok([&[FILE_TYPE][..], &iv, &mac, &ciphertext].concat())
}

/// Opens an attachment file, and gives it a key of its own if it had none.
/// `None` marks a file that neither the target key nor `keys` can open.
pub fn rewrap_file(
    keys: &crate::locked::Keys,
    entry_key: Option<&str>,
    file_key: Option<&str>,
    data: &[u8],
) -> Result<Option<RewrappedFile>> {
    let item_keys = entry_key.map(|key| unwrap_key(keys, key)).transpose()?;
    let target = item_keys.as_ref().unwrap_or(keys);

    if let Some(file_key) = file_key {
        let (current, file_keys) = match unwrap_key(target, file_key) {
            Ok(file_keys) => (true, file_keys),
            Err(_) => match unwrap_key(keys, file_key) {
                Ok(file_keys) => (false, file_keys),
                Err(_) => return Ok(None),
            },
        };
        return Ok(decrypt_file(data, &file_keys).map(|mut plaintext| {
            let digest = digest(&plaintext);
            plaintext.zeroize();
            RewrappedFile {
                current,
                digest,
                key: file_key.to_string(),
                data: crate::base64::encode(data),
            }
        }));
    }

    let (current, mut plaintext) = match decrypt_file(data, target) {
        Some(plaintext) => (true, plaintext),
        None => match decrypt_file(data, keys) {
            Some(plaintext) => (false, plaintext),
            None => return Ok(None),
        },
    };
    let (file_keys, wrapped) = generate_item_key(target)?;
    let res = RewrappedFile {
        current,
        digest: digest(&plaintext),
        key: wrapped,
        data: crate::base64::encode(encrypt_file(&plaintext, &file_keys)?),
    };
    plaintext.zeroize();
    Ok(Some(res))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys(seed: u8) -> crate::locked::Keys {
        let mut vec = crate::locked::Vec::new();
        vec.extend(std::iter::repeat_n(seed, KEY_LEN));
        crate::locked::Keys::new(vec)
    }

    #[test]
    fn test_generate_item_key_is_valid_and_unique() {
        let user = keys(0x11);
        let (first, wrapped_first) = generate_item_key(&user).unwrap();
        let (second, wrapped_second) = generate_item_key(&user).unwrap();
        assert_ne!(wrapped_first, wrapped_second);
        assert_ne!(first.enc_key(), second.enc_key());

        let unwrapped = unwrap_key(&user, &wrapped_first).unwrap();
        assert_eq!(unwrapped.enc_key(), first.enc_key());
        assert_eq!(unwrapped.mac_key(), first.mac_key());
    }

    #[test]
    fn test_rekey_cipher_rejects_keyed_and_undecryptable_entries() {
        let user = keys(0x11);
        let name = |keys| {
            crate::cipherstring::CipherString::encrypt_symmetric(keys, b"n")
                .unwrap()
                .to_string()
        };

        let mut keyed =
            serde_json::json!({ "name": name(&user), "key": "2.a|b|c" });
        assert!(rekey_cipher(&mut keyed, &user).is_err());

        for value in [name(&keys(0x33)), "0.aXY=|Y3Q=".to_string()] {
            let mut cipher = serde_json::json!({ "name": value });
            assert!(rekey_cipher(&mut cipher, &user).is_err());
        }
    }

    #[test]
    fn test_uri_checksum_matches_the_official_client() {
        // test vector from bitwarden/sdk-internal
        assert_eq!(
            uri_checksum(b"https://test.com"),
            "OWk2vQvwYD1nhLZdA+ltrpBWbDa2JmHyjUEWxRZSS8w="
        );
    }

    #[test]
    fn test_file_format_round_trips_and_rejects_tampering() {
        let user = keys(0x11);
        let mut data = encrypt_file(b"contents", &user).unwrap();
        assert_eq!(data[0], FILE_TYPE);
        assert_eq!(decrypt_file(&data, &user).unwrap(), b"contents");
        assert!(decrypt_file(&data, &keys(0x22)).is_none());
        *data.last_mut().unwrap() ^= 1;
        assert!(decrypt_file(&data, &user).is_none());
        assert!(decrypt_file(&[FILE_TYPE], &user).is_none());
    }
}
