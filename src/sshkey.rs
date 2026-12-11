//! SSH key helpers shared by the `rbw ssh` commands: key generation, import
//! validation, canonical public key and fingerprint derivation.
//!
//! Nothing in this module logs or formats private key material.

use anyhow::Context as _;
use base64::Engine as _;

pub const DEFAULT_RSA_BITS: u32 = 4096;
pub const MIN_RSA_BITS: u32 = 3072;
pub const MAX_RSA_BITS: u32 = 16384;
/// Largest private key file accepted by `import`.
pub const MAX_IMPORT_SIZE: u64 = 64 * 1024;
const MAX_COMMENT_LEN: usize = 256;

#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub enum Algorithm {
    MlDsa44Ed25519,
    Ed25519,
    EcdsaP256,
    EcdsaP384,
    EcdsaP521,
    Rsa,
}

/// Generate a new unencrypted keypair.
///
/// `bits` is only valid for [`Algorithm::Rsa`] (default 4096, at least 3072).
pub fn generate(
    algorithm: Algorithm,
    bits: Option<u32>,
    comment: &str,
) -> anyhow::Result<ssh_key::PrivateKey> {
    let bits = validate_bits(algorithm, bits)?;
    let mut rng = rand::rng();
    let mut key = match algorithm {
        Algorithm::Rsa => {
            let pair = ssh_key::private::RsaKeypair::random(
                &mut rng,
                usize::try_from(bits)?,
            )
            .context("failed to generate RSA key")?;
            ssh_key::PrivateKey::new(
                ssh_key::private::KeypairData::from(pair),
                "",
            )
            .context("failed to build RSA key")?
        }
        other => {
            let alg = match other {
                Algorithm::MlDsa44Ed25519 => {
                    ssh_key::Algorithm::MlDsa44Ed25519
                }
                Algorithm::Ed25519 => ssh_key::Algorithm::Ed25519,
                Algorithm::EcdsaP256 => ssh_key::Algorithm::Ecdsa {
                    curve: ssh_key::EcdsaCurve::NistP256,
                },
                Algorithm::EcdsaP384 => ssh_key::Algorithm::Ecdsa {
                    curve: ssh_key::EcdsaCurve::NistP384,
                },
                Algorithm::EcdsaP521 => ssh_key::Algorithm::Ecdsa {
                    curve: ssh_key::EcdsaCurve::NistP521,
                },
                Algorithm::Rsa => unreachable!(),
            };
            ssh_key::PrivateKey::random(&mut rng, alg)
                .context("failed to generate key")?
        }
    };
    key.set_comment(sanitize_comment(comment));
    Ok(key)
}

/// Returns the RSA modulus size to use (`0` for non-RSA algorithms).
pub fn validate_bits(
    algorithm: Algorithm,
    bits: Option<u32>,
) -> anyhow::Result<u32> {
    match (algorithm, bits) {
        (Algorithm::Rsa, None) => Ok(DEFAULT_RSA_BITS),
        (Algorithm::Rsa, Some(bits)) => {
            if !(MIN_RSA_BITS..=MAX_RSA_BITS).contains(&bits) {
                anyhow::bail!(
                    "--bits must be between {MIN_RSA_BITS} and \
                     {MAX_RSA_BITS} for RSA keys"
                );
            }
            Ok(bits)
        }
        (_, None) => Ok(0),
        (_, Some(_)) => {
            anyhow::bail!("--bits is only valid with --algorithm rsa")
        }
    }
}

/// Replace control characters and cap the length of a key comment.
pub fn sanitize_comment(comment: &str) -> String {
    comment
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_COMMENT_LEN)
        .collect::<String>()
        .trim()
        .to_string()
}

fn read_string<'a>(data: &mut &'a [u8]) -> Option<&'a [u8]> {
    let len =
        usize::try_from(u32::from_be_bytes(data.get(..4)?.try_into().ok()?))
            .ok()?;
    let s = data.get(4..4usize.checked_add(len)?)?;
    *data = &data[4 + len..];
    Some(s)
}

/// Read the public key algorithm name out of an OpenSSH private key file
/// without needing to decrypt it.
pub fn peek_algorithm(pem: &str) -> anyhow::Result<String> {
    const MAGIC: &[u8] = b"openssh-key-v1\0";
    let mut lines = pem.lines().map(str::trim).filter(|l| !l.is_empty());
    if lines.next() != Some("-----BEGIN OPENSSH PRIVATE KEY-----") {
        anyhow::bail!(
            "not an OpenSSH private key (expected a \
             \"BEGIN OPENSSH PRIVATE KEY\" file)"
        );
    }
    let body: String = lines
        .take_while(|l| *l != "-----END OPENSSH PRIVATE KEY-----")
        .collect();
    let raw = base64::engine::general_purpose::STANDARD
        .decode(body)
        .context("malformed OpenSSH private key")?;
    let mut data = raw
        .strip_prefix(MAGIC)
        .context("malformed OpenSSH private key")?;
    let malformed = || anyhow::anyhow!("malformed OpenSSH private key");
    for _ in 0..3 {
        read_string(&mut data).ok_or_else(malformed)?;
    }
    data = data.get(4..).ok_or_else(malformed)?; // number of keys
    let mut public = read_string(&mut data).ok_or_else(malformed)?;
    let alg = read_string(&mut public).ok_or_else(malformed)?;
    String::from_utf8(alg.to_vec()).map_err(|_| malformed())
}

/// Reject algorithms that `rbw ssh import` does not support.
pub fn check_importable_algorithm(alg: &str) -> anyhow::Result<()> {
    if alg == "ssh-dss" {
        anyhow::bail!("ssh-dss (DSA) keys are not supported");
    }
    if alg.starts_with("sk-") {
        anyhow::bail!("hardware-backed sk-* keys are not supported");
    }
    if alg.contains("-cert") {
        anyhow::bail!("SSH certificates (-cert) are not supported");
    }
    Ok(())
}

/// Parse an OpenSSH private key file, rejecting unsupported key types. The
/// returned key may still be encrypted (see `is_encrypted`).
pub fn parse_private_key(pem: &str) -> anyhow::Result<ssh_key::PrivateKey> {
    let alg = peek_algorithm(pem)?;
    check_importable_algorithm(&alg)?;
    ssh_key::PrivateKey::from_openssh(pem)
        .map_err(|e| anyhow::anyhow!("failed to parse private key: {e}"))
}

/// Size in bits of an RSA key, `None` for other algorithms.
pub fn rsa_bits(key: &ssh_key::PrivateKey) -> Option<u32> {
    key.key_data()
        .rsa()
        .map(ssh_key::private::RsaKeypair::key_size)
}

/// The canonical vault fields derived from an unencrypted key.
pub struct KeyMaterial {
    pub private_key: zeroize::Zeroizing<String>,
    pub public_key: String,
    pub fingerprint: String,
}

/// Derive the vault fields. When `comment` is `Some`, it overrides the key's
/// embedded comment (sanitized); otherwise the embedded one is sanitized.
pub fn key_material(
    key: &ssh_key::PrivateKey,
    comment: Option<&str>,
) -> anyhow::Result<KeyMaterial> {
    if key.is_encrypted() {
        anyhow::bail!("private key is still encrypted");
    }
    let mut key = key.clone();
    let comment = sanitize_comment(
        comment.map_or_else(|| key.comment().as_ref(), |c| c),
    );
    key.set_comment(comment);
    let private_key = key
        .to_openssh(ssh_key::LineEnding::LF)
        .context("failed to encode private key")?;
    let public_key = key
        .public_key()
        .to_openssh()
        .context("failed to encode public key")?;
    let fingerprint = key.fingerprint(ssh_key::HashAlg::Sha256).to_string();
    Ok(KeyMaterial {
        private_key,
        public_key,
        fingerprint,
    })
}

/// How a key rates in `rbw ssh audit`, ignoring age.
#[derive(Copy, Clone, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Health {
    Ok,
    /// RSA below [`MIN_RSA_BITS`].
    Weak,
    /// `ssh-dss`.
    Legacy,
    Unparseable,
}

impl Health {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Weak => "weak",
            Self::Legacy => "legacy",
            Self::Unparseable => "unparseable",
        }
    }
}

/// Non-sensitive facts derived from a `public_key` line.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PublicInfo {
    pub algorithm: String,
    pub bits: Option<u32>,
    pub fingerprint: String,
    pub comment: String,
    pub health: Health,
}

impl PublicInfo {
    /// Sentinel used when the public key is missing or fails to parse.
    pub fn unknown() -> Self {
        Self {
            algorithm: "unknown".to_string(),
            bits: None,
            fingerprint: "-".to_string(),
            comment: String::new(),
            health: Health::Unparseable,
        }
    }
}

fn mpint_bits(bytes: &[u8]) -> Option<u32> {
    let first = bytes.iter().position(|b| *b != 0)?;
    let top = u32::from(bytes[first]).leading_zeros() - 24;
    u32::try_from((bytes.len() - first) * 8)
        .ok()
        .map(|b| b - top)
}

/// `ssh-key` gates DSA parsing, so classify `ssh-dss` from the raw blob.
fn classify_dss(line: &str) -> Option<PublicInfo> {
    let mut parts = line.split_whitespace();
    if parts.next()? != "ssh-dss" {
        return None;
    }
    let blob = base64::engine::general_purpose::STANDARD
        .decode(parts.next()?)
        .ok()?;
    let mut data = &blob[..];
    if read_string(&mut data)? != b"ssh-dss" {
        return None;
    }
    let p = read_string(&mut data)?;
    let digest = {
        use sha2::Digest as _;
        sha2::Sha256::digest(&blob)
    };
    let comment = parts.collect::<Vec<_>>().join(" ");
    Some(PublicInfo {
        algorithm: "ssh-dss".to_string(),
        bits: mpint_bits(p),
        fingerprint: format!(
            "SHA256:{}",
            base64::engine::general_purpose::STANDARD_NO_PAD.encode(digest)
        ),
        comment: sanitize_comment(&comment),
        health: Health::Legacy,
    })
}

/// Derive algorithm, size, fingerprint and comment from a public key line.
/// Anything unparseable (or missing) yields [`PublicInfo::unknown`].
pub fn inspect_public_key(public_key: Option<&str>) -> PublicInfo {
    let Some(line) = public_key.map(str::trim) else {
        return PublicInfo::unknown();
    };
    if let Some(info) = classify_dss(line) {
        return info;
    }
    let Ok(key) = ssh_key::PublicKey::from_openssh(line) else {
        return PublicInfo::unknown();
    };
    let algorithm = key.algorithm().to_string();
    let bits = key.key_data().rsa().map_or_else(
        || {
            if algorithm == "ssh-ed25519" {
                Some(256)
            } else {
                algorithm
                    .strip_prefix("ecdsa-sha2-nistp")
                    .and_then(|n| n.parse().ok())
            }
        },
        |rsa| mpint_bits(rsa.n().as_bytes()),
    );
    let health = if bits.is_some_and(|b| b < MIN_RSA_BITS)
        && key.key_data().rsa().is_some()
    {
        Health::Weak
    } else {
        Health::Ok
    };
    PublicInfo {
        algorithm,
        bits,
        fingerprint: key.fingerprint(ssh_key::HashAlg::Sha256).to_string(),
        comment: sanitize_comment(key.comment().as_ref()),
        health,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ed25519(comment: &str) -> ssh_key::PrivateKey {
        generate(Algorithm::Ed25519, None, comment).unwrap()
    }

    #[test]
    fn bits_only_valid_for_rsa() {
        assert_eq!(validate_bits(Algorithm::Rsa, None).unwrap(), 4096);
        assert_eq!(validate_bits(Algorithm::Rsa, Some(3072)).unwrap(), 3072);
        assert!(validate_bits(Algorithm::Rsa, Some(2048)).is_err());
        assert!(validate_bits(Algorithm::Rsa, Some(16385)).is_err());
        assert!(validate_bits(Algorithm::Ed25519, Some(4096)).is_err());
        assert!(generate(Algorithm::EcdsaP256, Some(3072), "").is_err());
    }

    #[test]
    fn generates_every_non_rsa_algorithm() {
        for (alg, name) in [
            (Algorithm::MlDsa44Ed25519, "ssh-mldsa44-ed25519"),
            (Algorithm::Ed25519, "ssh-ed25519"),
            (Algorithm::EcdsaP256, "ecdsa-sha2-nistp256"),
            (Algorithm::EcdsaP384, "ecdsa-sha2-nistp384"),
            (Algorithm::EcdsaP521, "ecdsa-sha2-nistp521"),
        ] {
            let key = generate(alg, None, "").unwrap();
            let material = key_material(&key, None).unwrap();
            assert!(
                material.public_key.starts_with(name),
                "{name}: {}",
                material.public_key
            );
            assert!(material.fingerprint.starts_with("SHA256:"));
        }
    }

    #[test]
    fn material_roundtrips_and_public_line_has_no_private_data() {
        let key = ed25519("me@host");
        let material = key_material(&key, None).unwrap();
        assert!(material.private_key.contains("BEGIN OPENSSH PRIVATE KEY"));
        assert!(!material.private_key.contains('\r'));
        assert!(!material.public_key.contains("PRIVATE"));
        assert!(material.public_key.ends_with("me@host"));
        let parsed = parse_private_key(&material.private_key).unwrap();
        assert_eq!(
            key_material(&parsed, None).unwrap().fingerprint,
            material.fingerprint
        );
    }

    #[test]
    fn comment_override_and_sanitizing() {
        let key = ed25519("old");
        let material = key_material(&key, Some("new\nline\x07")).unwrap();
        assert!(material.public_key.ends_with("new line"));
        assert!(!material.public_key.contains('\n'));
        assert_eq!(sanitize_comment(&"a".repeat(1000)).len(), 256);
    }

    #[test]
    fn rejects_non_openssh_formats() {
        assert!(parse_private_key("-----BEGIN RSA PRIVATE KEY-----\nAA\n")
            .is_err());
        assert!(parse_private_key("hello").is_err());
    }

    #[test]
    fn rejects_unsupported_algorithms() {
        assert!(check_importable_algorithm("ssh-dss").is_err());
        assert!(
            check_importable_algorithm("sk-ssh-ed25519@openssh.com").is_err()
        );
        assert!(check_importable_algorithm(
            "sk-ecdsa-sha2-nistp256@openssh.com"
        )
        .is_err());
        assert!(check_importable_algorithm(
            "ssh-ed25519-cert-v01@openssh.com"
        )
        .is_err());
        assert!(check_importable_algorithm("ssh-ed25519").is_ok());
        assert!(check_importable_algorithm("ssh-rsa").is_ok());
    }

    fn fake_pem(alg: &str) -> String {
        fn put(out: &mut Vec<u8>, s: &[u8]) {
            out.extend(u32::try_from(s.len()).unwrap().to_be_bytes());
            out.extend(s);
        }
        let mut raw = b"openssh-key-v1\0".to_vec();
        put(&mut raw, b"none");
        put(&mut raw, b"none");
        put(&mut raw, b"");
        raw.extend(1u32.to_be_bytes());
        let mut public = Vec::new();
        put(&mut public, alg.as_bytes());
        put(&mut raw, &public);
        put(&mut raw, b"");
        format!(
            "-----BEGIN OPENSSH PRIVATE KEY-----\n{}\n\
             -----END OPENSSH PRIVATE KEY-----\n",
            base64::engine::general_purpose::STANDARD.encode(raw)
        )
    }

    #[test]
    fn import_rejects_dss_sk_and_cert_by_name() {
        for alg in [
            "ssh-dss",
            "sk-ssh-ed25519@openssh.com",
            "ssh-ed25519-cert-v01@openssh.com",
        ] {
            let err = parse_private_key(&fake_pem(alg)).unwrap_err();
            assert!(
                err.to_string().contains("not supported"),
                "{alg}: {err}"
            );
        }
        assert_eq!(
            peek_algorithm(&fake_pem("ssh-ed25519")).unwrap(),
            "ssh-ed25519"
        );
    }

    #[test]
    fn encrypted_keys_are_detected_and_decrypt() {
        let key = ed25519("c");
        let mut rng = rand::rng();
        let encrypted = key.encrypt(&mut rng, "pw").unwrap();
        let pem = encrypted.to_openssh(ssh_key::LineEnding::LF).unwrap();
        let parsed = parse_private_key(&pem).unwrap();
        assert!(parsed.is_encrypted());
        assert!(key_material(&parsed, None).is_err());
        assert!(parsed.decrypt("wrong").is_err());
        let plain = parsed.decrypt("pw").unwrap();
        assert_eq!(
            key_material(&plain, None).unwrap().fingerprint,
            key_material(&key, None).unwrap().fingerprint
        );
    }

    #[test]
    fn inspects_public_keys() {
        let key = ed25519("me@host");
        let m = key_material(&key, None).unwrap();
        let info = inspect_public_key(Some(&m.public_key));
        assert_eq!(info.algorithm, "ssh-ed25519");
        assert_eq!(info.bits, Some(256));
        assert_eq!(info.fingerprint, m.fingerprint);
        assert_eq!(info.comment, "me@host");
        assert_eq!(info.health, Health::Ok);

        let key = generate(Algorithm::EcdsaP384, None, "").unwrap();
        let m = key_material(&key, None).unwrap();
        assert_eq!(inspect_public_key(Some(&m.public_key)).bits, Some(384));

        let key = generate(Algorithm::MlDsa44Ed25519, None, "").unwrap();
        let m = key_material(&key, None).unwrap();
        let info = inspect_public_key(Some(&m.public_key));
        assert_eq!(info.algorithm, "ssh-mldsa44-ed25519");
        assert_eq!(info.bits, None);
        assert_eq!(info.health, Health::Ok);
    }

    #[test]
    fn rsa_below_3072_is_weak() {
        let pair =
            ssh_key::private::RsaKeypair::random(&mut rand::rng(), 2048)
                .unwrap();
        let key = ssh_key::PrivateKey::new(
            ssh_key::private::KeypairData::from(pair),
            "",
        )
        .unwrap();
        let line = key.public_key().to_openssh().unwrap();
        let info = inspect_public_key(Some(&line));
        assert_eq!(info.algorithm, "ssh-rsa");
        assert_eq!(info.bits, Some(2048));
        assert_eq!(info.health, Health::Weak);
    }

    #[test]
    fn dss_is_legacy_with_bits() {
        // minimal synthetic blob: "ssh-dss", p (1024-bit), q, g, y
        let mut blob = Vec::new();
        let mut put = |b: &[u8]| {
            blob.extend((u32::try_from(b.len()).unwrap()).to_be_bytes());
            blob.extend(b);
        };
        put(b"ssh-dss");
        let mut p = vec![0_u8];
        p.extend([0xff; 128]);
        put(&p);
        put(&[1]);
        put(&[1]);
        put(&[1]);
        let line = format!(
            "ssh-dss {} legacy\tbox",
            base64::engine::general_purpose::STANDARD.encode(&blob)
        );
        let info = inspect_public_key(Some(&line));
        assert_eq!(info.algorithm, "ssh-dss");
        assert_eq!(info.bits, Some(1024));
        assert_eq!(info.health, Health::Legacy);
        assert!(info.fingerprint.starts_with("SHA256:"));
        assert_eq!(info.comment, "legacy box");
    }

    #[test]
    fn unparseable_yields_sentinels() {
        for line in [None, Some("garbage"), Some("ssh-ed25519 AAAA")] {
            let info = inspect_public_key(line);
            assert_eq!(info, PublicInfo::unknown());
            assert_eq!(info.algorithm, "unknown");
            assert_eq!(info.fingerprint, "-");
            assert_eq!(info.health, Health::Unparseable);
        }
    }
}
