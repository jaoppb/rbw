use crate::prelude::*;

use sha1::Digest as _;

pub struct Identity {
    pub email: String,
    pub keys: crate::locked::Keys,
    pub master_password_hash: crate::locked::PasswordHash,
}

impl Identity {
    pub fn new(
        email: &str,
        password: &crate::locked::Password,
        kdf: crate::api::KdfType,
        iterations: u32,
        memory: Option<u32>,
        parallelism: Option<u32>,
    ) -> Result<Self> {
        let email = email.trim().to_lowercase();

        let iterations = std::num::NonZeroU32::new(iterations)
            .ok_or(Error::Pbkdf2ZeroIterations)?;

        let mut keys = crate::locked::Vec::new();
        keys.extend(std::iter::repeat_n(0, 64));

        let enc_key = &mut keys.data_mut()[0..32];

        match kdf {
            crate::api::KdfType::Pbkdf2 => {
                pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(
                    password.password(),
                    email.as_bytes(),
                    iterations.get(),
                    enc_key,
                )
                .map_err(|_| Error::Pbkdf2)?;
            }

            crate::api::KdfType::Argon2id => {
                let mut hasher = sha2::Sha256::new();
                hasher.update(email.as_bytes());
                let salt = hasher.finalize();

                let argon2_config = argon2::Argon2::new(
                    argon2::Algorithm::Argon2id,
                    argon2::Version::V0x13,
                    argon2::Params::new(
                        memory.unwrap() * 1024,
                        iterations.get(),
                        parallelism.unwrap(),
                        Some(32),
                    )
                    .unwrap(),
                );
                argon2::Argon2::hash_password_into(
                    &argon2_config,
                    password.password(),
                    &salt,
                    enc_key,
                )
                .map_err(|_| Error::Argon2)?;
            }
        }

        let mut hash = crate::locked::Vec::new();
        hash.extend(std::iter::repeat_n(0, 32));
        pbkdf2::pbkdf2::<hmac::Hmac<sha2::Sha256>>(
            enc_key,
            password.password(),
            1,
            hash.data_mut(),
        )
        .map_err(|_| Error::Pbkdf2)?;

        let hkdf = hkdf::Hkdf::<sha2::Sha256>::from_prk(enc_key)
            .map_err(|_| Error::HkdfExpand)?;
        hkdf.expand(b"enc", enc_key)
            .map_err(|_| Error::HkdfExpand)?;
        let mac_key = &mut keys.data_mut()[32..64];
        hkdf.expand(b"mac", mac_key)
            .map_err(|_| Error::HkdfExpand)?;

        let keys = crate::locked::Keys::new(keys);
        let master_password_hash = crate::locked::PasswordHash::new(hash);

        Ok(Self {
            email: email.clone(),
            keys,
            master_password_hash,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_password(s: &str) -> crate::locked::Password {
        let mut v = crate::locked::Vec::new();
        v.extend(s.as_bytes().iter().copied());
        crate::locked::Password::new(v)
    }

    #[test]
    fn test_kdf_pbkdf2_hkdf_deterministic_vector() {
        let pw = make_password("correcthorsebatterystaple");
        let id = Identity::new(
            "  User@Example.COM  ",
            &pw,
            crate::api::KdfType::Pbkdf2,
            100,
            None,
            None,
        )
        .unwrap();
        assert_eq!(id.email, "user@example.com");
        assert_eq!(
            crate::base64::encode(id.keys.enc_key()),
            "5zRMliOWbUfUQnHw/6w5x50YDVIZK7OhjDqbhTT2wUM="
        );
        assert_eq!(
            crate::base64::encode(id.keys.mac_key()),
            "P/931K7xsU2JTS9QskvLhCVYrojlJA171OfoEnkYHlc="
        );
        assert_eq!(
            crate::base64::encode(id.master_password_hash.hash()),
            "LZTtEXp373Cqdlg7tG8R57ZGob3+oLSP1dHt9pBAOF4="
        );
    }

    #[test]
    fn test_kdf_argon2id_hkdf_deterministic_vector() {
        let pw = make_password("correcthorsebatterystaple");
        let id = Identity::new(
            "user@example.com",
            &pw,
            crate::api::KdfType::Argon2id,
            2,
            Some(16),
            Some(1),
        )
        .unwrap();
        assert_eq!(
            crate::base64::encode(id.keys.enc_key()),
            "GvDHq2jfiIBKGznzzq24TyGxQCMtmpdGAYP+0oY0bo0="
        );
        assert_eq!(
            crate::base64::encode(id.keys.mac_key()),
            "hlp7NPCkVq8mQ6gGxlzW+CAOWFTIzmNhb4wvJzVtanQ="
        );
        assert_eq!(
            crate::base64::encode(id.master_password_hash.hash()),
            "kOhVvviDtlGEt3rSeC+X71hm+wbnTbTgfMFGyvw5cjA="
        );
    }
}
