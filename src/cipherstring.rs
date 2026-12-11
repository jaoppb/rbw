use crate::prelude::*;

use aes::cipher::{
    BlockModeDecrypt as _, BlockModeEncrypt as _, KeyIvInit as _,
};
use hmac::{KeyInit as _, Mac as _};
use pkcs8::DecodePrivateKey as _;
use rand::Rng as _;
use zeroize::Zeroize as _;

pub enum CipherString {
    Symmetric {
        // ty: 2 (AES_256_CBC_HMAC_SHA256)
        iv: Vec<u8>,
        ciphertext: Vec<u8>,
        mac: Option<Vec<u8>>,
    },
    Asymmetric {
        // ty: 4 (RSA_2048_OAEP_SHA1)
        ciphertext: Vec<u8>,
    },
}

impl CipherString {
    pub fn new(s: &str) -> Result<Self> {
        let parts: Vec<&str> = s.split('.').collect();
        if parts.len() != 2 {
            return Err(Error::InvalidCipherString {
                reason: "couldn't find type".to_string(),
            });
        }

        let ty = parts[0].as_bytes();
        if ty.len() != 1 {
            return Err(Error::UnimplementedCipherStringType {
                ty: parts[0].to_string(),
            });
        }

        let ty = ty[0] - b'0';
        let contents = parts[1];

        match ty {
            2 => {
                let parts: Vec<&str> = contents.split('|').collect();
                if parts.len() < 2 || parts.len() > 3 {
                    return Err(Error::InvalidCipherString {
                        reason: format!(
                            "type 2 cipherstring with {} parts",
                            parts.len()
                        ),
                    });
                }

                let iv = crate::base64::decode(parts[0])
                    .map_err(|source| Error::InvalidBase64 { source })?;
                let ciphertext = crate::base64::decode(parts[1])
                    .map_err(|source| Error::InvalidBase64 { source })?;
                let mac =
                    if parts.len() > 2 {
                        Some(crate::base64::decode(parts[2]).map_err(
                            |source| Error::InvalidBase64 { source },
                        )?)
                    } else {
                        None
                    };

                Ok(Self::Symmetric {
                    iv,
                    ciphertext,
                    mac,
                })
            }
            4 | 6 => {
                // the only difference between 4 and 6 is the HMAC256
                // signature appended at the end
                // https://github.com/bitwarden/jslib/blob/785b681f61f81690de6df55159ab07ae710bcfad/src/enums/encryptionType.ts#L8
                // format is: <cipher_text_b64>|<hmac_sig>
                let contents = contents.split('|').next().unwrap();
                let ciphertext = crate::base64::decode(contents)
                    .map_err(|source| Error::InvalidBase64 { source })?;
                Ok(Self::Asymmetric { ciphertext })
            }
            _ => {
                if ty < 6 {
                    Err(Error::TooOldCipherStringType { ty: ty.to_string() })
                } else {
                    Err(Error::UnimplementedCipherStringType {
                        ty: ty.to_string(),
                    })
                }
            }
        }
    }

    pub fn encrypt_symmetric(
        keys: &crate::locked::Keys,
        plaintext: &[u8],
    ) -> Result<Self> {
        let iv = random_iv();

        let cipher = cbc::Encryptor::<aes::Aes256>::new_from_slices(
            keys.enc_key(),
            iv.as_slice(),
        )
        .map_err(|source| Error::CreateBlockMode { source })?;
        let ciphertext =
            cipher.encrypt_padded_vec::<block_padding::Pkcs7>(plaintext);

        let mut digest =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(keys.mac_key())
                .map_err(|source| Error::CreateHmac { source })?;
        digest.update(&iv);
        digest.update(&ciphertext);
        let mac = digest.finalize().into_bytes().as_slice().to_vec();

        Ok(Self::Symmetric {
            iv,
            ciphertext,
            mac: Some(mac),
        })
    }

    pub fn decrypt_symmetric(
        &self,
        keys: &crate::locked::Keys,
        entry_key: Option<&crate::locked::Keys>,
    ) -> Result<Vec<u8>> {
        if let Self::Symmetric {
            iv,
            ciphertext,
            mac,
        } = self
        {
            let cipher = decrypt_common_symmetric(
                entry_key.unwrap_or(keys),
                iv,
                ciphertext,
                mac.as_deref(),
            )?;
            cipher
                .decrypt_padded_vec::<block_padding::Pkcs7>(ciphertext)
                .map_err(|source| Error::Decrypt { source })
        } else {
            Err(Error::InvalidCipherString {
                reason:
                    "found an asymmetric cipherstring, expecting symmetric"
                        .to_string(),
            })
        }
    }

    pub fn decrypt_locked_symmetric(
        &self,
        keys: &crate::locked::Keys,
    ) -> Result<crate::locked::Vec> {
        if let Self::Symmetric {
            iv,
            ciphertext,
            mac,
        } = self
        {
            let mut res = crate::locked::Vec::new();
            res.extend(ciphertext.iter().copied());
            let cipher = decrypt_common_symmetric(
                keys,
                iv,
                ciphertext,
                mac.as_deref(),
            )?;
            cipher
                .decrypt_padded::<block_padding::Pkcs7>(res.data_mut())
                .map_err(|source| Error::Decrypt { source })?;
            Ok(res)
        } else {
            Err(Error::InvalidCipherString {
                reason:
                    "found an asymmetric cipherstring, expecting symmetric"
                        .to_string(),
            })
        }
    }

    pub fn decrypt_locked_asymmetric(
        &self,
        private_key: &crate::locked::PrivateKey,
    ) -> Result<crate::locked::Vec> {
        if let Self::Asymmetric { ciphertext } = self {
            let privkey_data = private_key.private_key();
            let privkey_data =
                pkcs7_unpad(privkey_data).ok_or(Error::Padding)?;
            let pkey = rsa::PrivateKey::from_pkcs8_der(privkey_data)
                .map_err(|source| Error::RsaPkcs8 { source })?;
            let mut bytes = pkey
                .decrypt(rsa::Oaep::<sha1::Sha1>::new(), ciphertext)
                .map_err(|source| Error::Rsa { source })?;

            // XXX it'd be great if the rsa crate would let us decrypt
            // into a preallocated buffer directly to avoid the
            // intermediate vec that needs to be manually zeroized, etc
            let mut res = crate::locked::Vec::new();
            res.extend(bytes.iter().copied());
            bytes.zeroize();

            Ok(res)
        } else {
            Err(Error::InvalidCipherString {
                reason:
                    "found a symmetric cipherstring, expecting asymmetric"
                        .to_string(),
            })
        }
    }
}

fn decrypt_common_symmetric(
    keys: &crate::locked::Keys,
    iv: &[u8],
    ciphertext: &[u8],
    mac: Option<&[u8]>,
) -> Result<cbc::Decryptor<aes::Aes256>> {
    if let Some(mac) = mac {
        let mut key =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(keys.mac_key())
                .map_err(|source| Error::CreateHmac { source })?;
        key.update(iv);
        key.update(ciphertext);

        if key.verify_slice(mac).is_err() {
            return Err(Error::InvalidMac);
        }
    }

    cbc::Decryptor::<aes::Aes256>::new_from_slices(keys.enc_key(), iv)
        .map_err(|source| Error::CreateBlockMode { source })
}

impl std::fmt::Display for CipherString {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            Self::Symmetric {
                iv,
                ciphertext,
                mac,
            } => {
                let iv = crate::base64::encode(iv);
                let ciphertext = crate::base64::encode(ciphertext);
                if let Some(mac) = &mac {
                    let mac = crate::base64::encode(mac);
                    write!(f, "2.{iv}|{ciphertext}|{mac}")
                } else {
                    write!(f, "2.{iv}|{ciphertext}")
                }
            }
            Self::Asymmetric { ciphertext } => {
                let ciphertext = crate::base64::encode(ciphertext);
                write!(f, "4.{ciphertext}")
            }
        }
    }
}

fn random_iv() -> Vec<u8> {
    let mut iv = vec![0_u8; 16];
    let mut rng = rand::rng();
    rng.fill_bytes(&mut iv);
    iv
}

// XXX this should ideally just be block_padding::Pkcs7::unpad, but i can't
// figure out how to get the generic types to work out
fn pkcs7_unpad(b: &[u8]) -> Option<&[u8]> {
    if b.is_empty() {
        return None;
    }

    let padding_val = b[b.len() - 1];
    if padding_val == 0 {
        return None;
    }

    let padding_len = usize::from(padding_val);
    if padding_len > b.len() {
        return None;
    }

    for c in b.iter().copied().skip(b.len() - padding_len) {
        if c != padding_val {
            return None;
        }
    }

    Some(&b[..b.len() - padding_len])
}

#[test]
fn test_pkcs7_unpad() {
    let tests = [
        (&[][..], None),
        (&[0x01][..], Some(&[][..])),
        (&[0x02, 0x02][..], Some(&[][..])),
        (&[0x03, 0x03, 0x03][..], Some(&[][..])),
        (&[0x69, 0x01][..], Some(&[0x69][..])),
        (&[0x69, 0x02, 0x02][..], Some(&[0x69][..])),
        (&[0x69, 0x03, 0x03, 0x03][..], Some(&[0x69][..])),
        (&[0x02][..], None),
        (&[0x03][..], None),
        (&[0x69, 0x69, 0x03, 0x03][..], None),
        (&[0x00][..], None),
        (&[0x02, 0x00][..], None),
    ];
    for (input, expected) in tests {
        let got = pkcs7_unpad(input);
        assert_eq!(got, expected);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_keys() -> crate::locked::Keys {
        let mut v = crate::locked::Vec::new();
        v.extend(std::iter::repeat_n(0x11, 32));
        v.extend(std::iter::repeat_n(0x22, 32));
        crate::locked::Keys::new(v)
    }

    #[test]
    fn test_cipherstring_type2_deterministic_vector() {
        let keys = make_keys();
        // AES-256-CBC(key=0x11*32, iv=0x42*16, pt=b"bitwarden-secret-payload") + HMAC-SHA256(key=0x22*32)
        let iv = [0x42_u8; 16];
        let plaintext = b"bitwarden-secret-payload";
        let cipher = cbc::Encryptor::<aes::Aes256>::new_from_slices(
            keys.enc_key(),
            &iv,
        )
        .unwrap();
        let ciphertext =
            cipher.encrypt_padded_vec::<block_padding::Pkcs7>(plaintext);
        let mut mac =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(keys.mac_key())
                .unwrap();
        mac.update(&iv);
        mac.update(&ciphertext);
        let mac_bytes = mac.finalize().into_bytes();

        let encoded = format!(
            "2.{}|{}|{}",
            crate::base64::encode(iv),
            crate::base64::encode(&ciphertext),
            crate::base64::encode(mac_bytes.as_slice()),
        );
        let expected = "2.QkJCQkJCQkJCQkJCQkJCQg==|aWGSfv1iD1wmr7tTJlTaeuF83AHYfl6oft38ITdSdBw=|3HaXHYSQtGfm7cf4UWsKOhm+YG8U/YHvBOlE8m6jMMs=";
        assert_eq!(encoded, expected);

        let cs = CipherString::new(expected).unwrap();
        assert_eq!(cs.decrypt_symmetric(&keys, None).unwrap(), plaintext);
        let locked = cs.decrypt_locked_symmetric(&keys).unwrap();
        assert_eq!(&locked.data()[..plaintext.len()], plaintext);

        let tampered = "2.QkJCQkJCQkJCQkJCQkJCQg==|aWGSfv1iD1wmr7tTJlTaeuF83AHYfl6oft38ITdSdBw=|AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
        let cs_tampered = CipherString::new(tampered).unwrap();
        assert!(matches!(
            cs_tampered.decrypt_symmetric(&keys, None),
            Err(Error::InvalidMac)
        ));
    }

    #[test]
    fn test_cipherstring_type4_and_type6_deterministic_vector() {
        let der_b64 = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDHX99GY1CiPEBSYuDveITRsqapSJQFJVv0P1mRale+bO5sVVLIAGx1EdSL63CUi6aVSKxhZ+VvOLuv+Kl1wVpC9stS2eWYDM0vk++kVn5R4eJaYQwqzEDImDYq0UmD/2/jeOygmOUTWorKD+GAoRK5CSNbQhqTapLHWybzDAN96g1JeiX7P8d4MbLR3w38/s3YMYf2RbDELt56yxq9RxuxazAIv40Qjw0F39P0wm37SnbFv3kFZQTuA4ms0OtN0tMb8W3ynAWFEGGgBuGtu6kT4F0gWgtHwfXyijnyrTifnE2px0+S8iFZO3qOlZjgG/EAJjb1+jHpCwqgi7pN54FdAgMBAAECggEAKDoAy6voLgOoGrdWmRqg+cpo9AjvzKYACqTphnyFXaeO547DmBT1zR0e3GhRm7cdkktKdJDI6wrwW435awfrFU3EMmBCgc47bBkWJftJm23PBNtF4DC79X04mKUHhzl3stbIL5MJzUDcde6EWjall23vk08gG5RKLy0GC83lunauswEJ7TEt4aknhRZLoUwt6jLWp9iqa9fM3tDtlfTEeCMlk0w/OjFzVobMREH/T84JOzk6mwT8vncjnMDwYtZPdNtfp1UhFF8xtxvU3FOGCYdIIKhzGNrgG0oHbhpca8aKJG7zCHbljMmgnC/SmUs69XSxLbNDhldTGoOR6wTrBQKBgQDiNCCT5KlLLnc92Dn0tQRv6dwhVQraqeZPNa4IgZoWMbr2cifnMwgFPyMnX1bRPyxaeTZcJ7/10/0jn+UtMm2IYjIbcRuU6oHfPsXBObvN2nxpz7BxSmryvGqxUOIGyN9emrJcSP+JasKfP3dLoEKvN5KxVuU6GPeSTNirA2quGwKBgQDhowhu8erlAqz6jlDFa66RTj+zcBZgOlbzKB2p4kN7Ez1sq9V+XKwTVbWhjBpdpM0bU3AzETCD36f/LCNhkc7+MQJvKicVo8lEDbRb+5JPK+PjrFddNkdeyDF8brm9sb3Oft2q/WYTqzEjhrZmUZEJ26IqVJg50cNoLwSnlhel5wKBgQCl5tll3rUTgNbPswB+qyy/7+MVR0wYp7dUrOghMPyT/pFDIuKFPPZK8s2TmOcRvKWJDZGC8Vxmrb3hHOp2xZ90AaECY2h5Ra1O0Lk1SGSnS/Enob2kuZHKycnuloXPuA+rUQYzjQ5t+LEZHvEdtEJ0Q+wAyNyCScF5uYbHlk/ttQKBgGc7UABybiWYs8tukUXBnnyccEiIX7Rm/KEDGY9AFd+ZTeEKPQMzIwc1j4P5tZZib/SwmATFOI0dJp94cjeRnkJt6c8yWe9soAiivIHY93eBfSINF2tuCfkzXnCvuAsx5sUzBffVN36INFMsrwbhCpqYAfmb+ol5jw17dYW3BdrBAoGBAL8V9neFJ42DWKekJxJ6Q2qLyhxJ9hIBd6Y0v6q3HZ3y+frIVayzcDOYWmce0TzHGszNhHsJi5fZUNl2QfCVf5Hbx15QxQbo0OTNDPboBBlKhYAf/E6Z8nYNKA9ihCEuTSr3biu2XPBPJg+OsWMvWX1VroYYN7mx6XMDvESta2Bu";
        let ct_b64 = "DKFzL6od/KUMKrMwLC8ISL2QoFJja2VN2BWzwrNgqWPDf+fMt2S97jLoVu10MPwzyef8hgt8YV+HGaxi7NLKUhgCcPk46k+jKgW9CJ9xEOwGSAyn1QgrMpY7VJxfL2waAh0yvX+GJOKLqgTOu6dyMf4wf7UFlUDWN3G7/6y6SROdkfZQezCS3saLG9ECNgxIjtTijIPT+bgBlRZomlcAa5LdEiuKYROti5kHSe0P1FW5qqWAJrBkbvvk3gZXIgl5BjvfA1NkEKb/QigpvvFcOBq0qj5bj3rvgCuG8LNfHOgvwtPxy5kXtykVCHgg6Mv+YT5T1Cbr2v3ylvUlHcwsag==";

        let der = crate::base64::decode(der_b64).unwrap();
        let pad_len = 16 - (der.len() % 16);
        let mut padded = der;
        padded.extend(std::iter::repeat_n(
            u8::try_from(pad_len).unwrap(),
            pad_len,
        ));
        let mut priv_vec = crate::locked::Vec::new();
        priv_vec.extend(padded.into_iter());
        let privkey = crate::locked::PrivateKey::new(priv_vec);

        let expected = [0xAB_u8; 64];

        let cs4 = CipherString::new(&format!("4.{ct_b64}")).unwrap();
        let dec4 = cs4.decrypt_locked_asymmetric(&privkey).unwrap();
        assert_eq!(dec4.data(), &expected);

        let cs6 =
            CipherString::new(&format!("6.{ct_b64}|ZmFrZWhtYWM=")).unwrap();
        let dec6 = cs6.decrypt_locked_asymmetric(&privkey).unwrap();
        assert_eq!(dec6.data(), &expected);
    }
}
