use crate::prelude::*;

pub async fn register(
    email: &str,
    apikey: crate::locked::ApiKey,
) -> Result<()> {
    let (client, config) = api_client_async().await?;

    client
        .register(email, &crate::config::device_id(&config).await?, &apikey)
        .await?;

    Ok(())
}

pub async fn login(
    email: &str,
    password: crate::locked::Password,
    two_factor_token: Option<&str>,
    two_factor_provider: Option<crate::api::TwoFactorProviderType>,
) -> Result<(
    String,
    String,
    crate::api::KdfType,
    u32,
    Option<u32>,
    Option<u32>,
    String,
)> {
    let (client, config) = api_client_async().await?;
    let (kdf, iterations, memory, parallelism) =
        client.prelogin(email).await?;

    let identity = crate::identity::Identity::new(
        email,
        &password,
        kdf,
        iterations,
        memory,
        parallelism,
    )?;
    let (access_token, refresh_token, protected_key) = client
        .login(
            email,
            config.sso_id.as_deref(),
            &crate::config::device_id(&config).await?,
            &identity.master_password_hash,
            two_factor_token,
            two_factor_provider,
        )
        .await?;

    Ok((
        access_token,
        refresh_token,
        kdf,
        iterations,
        memory,
        parallelism,
        protected_key,
    ))
}

pub async fn send_two_factor_email(
    email: &str,
    sso_email_2fa_session_token: &str,
) -> Result<()> {
    let (client, config) = api_client_async().await?;
    client
        .send_email_login(
            email,
            &crate::config::device_id(&config).await?,
            sso_email_2fa_session_token,
        )
        .await
}

#[derive(Clone, Copy)]
pub struct KdfConfig {
    pub kdf: crate::api::KdfType,
    pub iterations: u32,
    pub memory: Option<u32>,
    pub parallelism: Option<u32>,
}

pub fn unlock<S: std::hash::BuildHasher>(
    email: &str,
    password: &crate::locked::Password,
    kdf_config: KdfConfig,
    protected_key: &str,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String, S>,
) -> Result<(
    crate::locked::Keys,
    std::collections::HashMap<String, crate::locked::Keys>,
)> {
    let identity = crate::identity::Identity::new(
        email,
        password,
        kdf_config.kdf,
        kdf_config.iterations,
        kdf_config.memory,
        kdf_config.parallelism,
    )?;

    let protected_key =
        crate::cipherstring::CipherString::new(protected_key)?;
    let key = match protected_key.decrypt_locked_symmetric(&identity.keys) {
        Ok(master_keys) => crate::locked::Keys::new(master_keys),
        Err(Error::InvalidMac) => {
            return Err(Error::IncorrectPassword {
                message: "Password is incorrect. Try again.".to_string(),
            })
        }
        Err(e) => return Err(e),
    };

    let protected_private_key =
        crate::cipherstring::CipherString::new(protected_private_key)?;
    let private_key = crate::locked::PrivateKey::new(
        protected_private_key.decrypt_locked_symmetric(&key)?,
    );

    let mut org_keys = std::collections::HashMap::new();
    for (org_id, protected_org_key) in protected_org_keys {
        let protected_org_key =
            crate::cipherstring::CipherString::new(protected_org_key)?;
        let org_key = crate::locked::Keys::new(
            protected_org_key.decrypt_locked_asymmetric(&private_key)?,
        );
        org_keys.insert(org_id.clone(), org_key);
    }

    Ok((key, org_keys))
}

/// Refresh the in-memory org keys after a sync, without the master password.
///
/// Decrypts the protected key of every org in `protected_org_keys` that is
/// not already in `org_keys`, and drops orgs that are no longer present.
/// Keys of unchanged orgs are left untouched. An org whose key fails to
/// decrypt is skipped with a warning.
pub fn refresh_org_keys<
    S: std::hash::BuildHasher,
    S2: std::hash::BuildHasher,
>(
    user_keys: &crate::locked::Keys,
    protected_private_key: &str,
    protected_org_keys: &std::collections::HashMap<String, String, S>,
    org_keys: &mut std::collections::HashMap<String, crate::locked::Keys, S2>,
) -> Result<()> {
    org_keys.retain(|id, _| protected_org_keys.contains_key(id));
    if protected_org_keys
        .keys()
        .all(|id| org_keys.contains_key(id))
    {
        return Ok(());
    }

    let protected_private_key =
        crate::cipherstring::CipherString::new(protected_private_key)?;
    let private_key = crate::locked::PrivateKey::new(
        protected_private_key.decrypt_locked_symmetric(user_keys)?,
    );
    refresh_org_keys_with_private_key(
        &private_key,
        protected_org_keys,
        org_keys,
    );
    Ok(())
}

fn refresh_org_keys_with_private_key<
    S: std::hash::BuildHasher,
    S2: std::hash::BuildHasher,
>(
    private_key: &crate::locked::PrivateKey,
    protected_org_keys: &std::collections::HashMap<String, String, S>,
    org_keys: &mut std::collections::HashMap<String, crate::locked::Keys, S2>,
) {
    for (org_id, protected_org_key) in protected_org_keys {
        if org_keys.contains_key(org_id) {
            continue;
        }
        let res = crate::cipherstring::CipherString::new(protected_org_key)
            .and_then(|cs| cs.decrypt_locked_asymmetric(private_key));
        match res {
            Ok(key) => {
                org_keys
                    .insert(org_id.clone(), crate::locked::Keys::new(key));
            }
            Err(e) => {
                eprintln!(
                    "failed to decrypt key for organization {org_id}: {e}"
                );
            }
        }
    }
}

pub async fn sync(
    access_token: &str,
    refresh_token: &str,
) -> Result<(
    Option<String>,
    (
        String,
        String,
        String,
        std::collections::HashMap<String, String>,
        Vec<crate::db::Entry>,
    ),
)> {
    with_exchange_refresh_token_async(
        access_token,
        refresh_token,
        |access_token| {
            let access_token = access_token.to_string();
            Box::pin(async move { sync_once(&access_token).await })
        },
    )
    .await
}

async fn sync_once(
    access_token: &str,
) -> Result<(
    String,
    String,
    String,
    std::collections::HashMap<String, String>,
    Vec<crate::db::Entry>,
)> {
    let (client, _) = api_client_async().await?;
    client.sync(access_token).await
}

pub fn add(
    access_token: &str,
    refresh_token: &str,
    user_id: Option<&str>,
    cipher: &crate::api::CipherAdd<'_>,
) -> Result<(Option<String>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        add_once(access_token, user_id, cipher)
    })
}

fn add_once(
    access_token: &str,
    user_id: Option<&str>,
    cipher: &crate::api::CipherAdd<'_>,
) -> Result<()> {
    let encrypted_for = resolve_user_id(user_id, access_token)?;
    let (client, _) = api_client()?;
    client.add(access_token, cipher, &encrypted_for)?;
    Ok(())
}

pub fn edit(
    access_token: &str,
    refresh_token: &str,
    user_id: Option<&str>,
    cipher: &crate::api::CipherEdit<'_>,
) -> Result<(Option<String>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        edit_once(access_token, user_id, cipher)
    })
}

fn edit_once(
    access_token: &str,
    user_id: Option<&str>,
    cipher: &crate::api::CipherEdit<'_>,
) -> Result<()> {
    let encrypted_for = resolve_user_id(user_id, access_token)?;
    let (client, _) = api_client()?;
    client.edit(access_token, cipher, &encrypted_for)?;
    Ok(())
}

pub fn remove(
    access_token: &str,
    refresh_token: &str,
    id: &str,
) -> Result<(Option<String>, ())> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        remove_once(access_token, id)
    })
}

fn remove_once(access_token: &str, id: &str) -> Result<()> {
    let (client, _) = api_client()?;
    client.remove(access_token, id)?;
    Ok(())
}

/// Runs `f` with an API client, refreshing the access token if it expired.
/// The new access token is returned when that happened.
pub fn with_client<F, T>(
    access_token: &str,
    refresh_token: &str,
    f: F,
) -> Result<(Option<String>, T)>
where
    F: Fn(&crate::api::Client, &str) -> Result<T>,
{
    let (client, _) = api_client()?;
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        f(&client, access_token)
    })
}

/// The id of the logged in user, needed for `encryptedFor`.
pub fn user_id(known: Option<&str>, access_token: &str) -> Result<String> {
    resolve_user_id(known, access_token)
}

pub type FolderList = Vec<(String, String)>;

pub fn list_folders(
    access_token: &str,
    refresh_token: &str,
) -> Result<(Option<String>, FolderList)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        list_folders_once(access_token)
    })
}

fn list_folders_once(access_token: &str) -> Result<FolderList> {
    let (client, _) = api_client()?;
    client.folders(access_token)
}

pub fn create_folder(
    access_token: &str,
    refresh_token: &str,
    name: &str,
) -> Result<(Option<String>, String)> {
    with_exchange_refresh_token(access_token, refresh_token, |access_token| {
        create_folder_once(access_token, name)
    })
}

fn create_folder_once(access_token: &str, name: &str) -> Result<String> {
    let (client, _) = api_client()?;
    client.create_folder(access_token, name)
}

fn with_exchange_refresh_token<F, T>(
    access_token: &str,
    refresh_token: &str,
    f: F,
) -> Result<(Option<String>, T)>
where
    F: Fn(&str) -> Result<T>,
{
    match f(access_token) {
        Ok(t) => Ok((None, t)),
        Err(Error::RequestUnauthorized) => {
            let access_token = exchange_refresh_token(refresh_token)?;
            let t = f(&access_token)?;
            Ok((Some(access_token), t))
        }
        Err(e) => Err(e),
    }
}

async fn with_exchange_refresh_token_async<F, T>(
    access_token: &str,
    refresh_token: &str,
    f: F,
) -> Result<(Option<String>, T)>
where
    F: Fn(
            &str,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = Result<T>> + Send>,
        > + Send
        + Sync,
    T: Send,
{
    match f(access_token).await {
        Ok(t) => Ok((None, t)),
        Err(Error::RequestUnauthorized) => {
            let access_token =
                exchange_refresh_token_async(refresh_token).await?;
            let t = f(&access_token).await?;
            Ok((Some(access_token), t))
        }
        Err(e) => Err(e),
    }
}

fn exchange_refresh_token(refresh_token: &str) -> Result<String> {
    let (client, _) = api_client()?;
    client.exchange_refresh_token(refresh_token)
}

async fn exchange_refresh_token_async(refresh_token: &str) -> Result<String> {
    let (client, _) = api_client()?;
    client.exchange_refresh_token_async(refresh_token).await
}

fn api_client() -> Result<(crate::api::Client, crate::config::Config)> {
    let config = crate::config::Config::load()?;
    let client = crate::api::Client::new(
        &config.base_url(),
        &config.identity_url(),
        &config.ui_url(),
        config.client_cert_path(),
    );
    Ok((client, config))
}

async fn api_client_async(
) -> Result<(crate::api::Client, crate::config::Config)> {
    let config = crate::config::Config::load_async().await?;
    let client = crate::api::Client::new(
        &config.base_url(),
        &config.identity_url(),
        &config.ui_url(),
        config.client_cert_path(),
    );
    Ok((client, config))
}

#[derive(serde::Deserialize)]
struct JwtClaims {
    sub: Option<String>,
}

fn jwt_sub(access_token: &str) -> Option<String> {
    let mut parts = access_token.split('.');
    let _header = parts.next()?;
    let payload = parts.next()?;
    let _sig = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let decoded =
        crate::base64::decode_url_safe_no_pad(payload.trim_end_matches('='))
            .ok()?;
    let claims: JwtClaims = serde_json::from_slice(&decoded).ok()?;
    claims.sub.filter(|sub| !sub.is_empty())
}

fn resolve_user_id(
    user_id: Option<&str>,
    access_token: &str,
) -> Result<String> {
    if let Some(user_id) = user_id.filter(|id| !id.is_empty()) {
        return Ok(user_id.to_string());
    }
    jwt_sub(access_token).ok_or(Error::MissingUserId)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_DER_B64: &str = "MIIEvgIBADANBgkqhkiG9w0BAQEFAASCBKgwggSkAgEAAoIBAQDHX99GY1CiPEBSYuDveITRsqapSJQFJVv0P1mRale+bO5sVVLIAGx1EdSL63CUi6aVSKxhZ+VvOLuv+Kl1wVpC9stS2eWYDM0vk++kVn5R4eJaYQwqzEDImDYq0UmD/2/jeOygmOUTWorKD+GAoRK5CSNbQhqTapLHWybzDAN96g1JeiX7P8d4MbLR3w38/s3YMYf2RbDELt56yxq9RxuxazAIv40Qjw0F39P0wm37SnbFv3kFZQTuA4ms0OtN0tMb8W3ynAWFEGGgBuGtu6kT4F0gWgtHwfXyijnyrTifnE2px0+S8iFZO3qOlZjgG/EAJjb1+jHpCwqgi7pN54FdAgMBAAECggEAKDoAy6voLgOoGrdWmRqg+cpo9AjvzKYACqTphnyFXaeO547DmBT1zR0e3GhRm7cdkktKdJDI6wrwW435awfrFU3EMmBCgc47bBkWJftJm23PBNtF4DC79X04mKUHhzl3stbIL5MJzUDcde6EWjall23vk08gG5RKLy0GC83lunauswEJ7TEt4aknhRZLoUwt6jLWp9iqa9fM3tDtlfTEeCMlk0w/OjFzVobMREH/T84JOzk6mwT8vncjnMDwYtZPdNtfp1UhFF8xtxvU3FOGCYdIIKhzGNrgG0oHbhpca8aKJG7zCHbljMmgnC/SmUs69XSxLbNDhldTGoOR6wTrBQKBgQDiNCCT5KlLLnc92Dn0tQRv6dwhVQraqeZPNa4IgZoWMbr2cifnMwgFPyMnX1bRPyxaeTZcJ7/10/0jn+UtMm2IYjIbcRuU6oHfPsXBObvN2nxpz7BxSmryvGqxUOIGyN9emrJcSP+JasKfP3dLoEKvN5KxVuU6GPeSTNirA2quGwKBgQDhowhu8erlAqz6jlDFa66RTj+zcBZgOlbzKB2p4kN7Ez1sq9V+XKwTVbWhjBpdpM0bU3AzETCD36f/LCNhkc7+MQJvKicVo8lEDbRb+5JPK+PjrFddNkdeyDF8brm9sb3Oft2q/WYTqzEjhrZmUZEJ26IqVJg50cNoLwSnlhel5wKBgQCl5tll3rUTgNbPswB+qyy/7+MVR0wYp7dUrOghMPyT/pFDIuKFPPZK8s2TmOcRvKWJDZGC8Vxmrb3hHOp2xZ90AaECY2h5Ra1O0Lk1SGSnS/Enob2kuZHKycnuloXPuA+rUQYzjQ5t+LEZHvEdtEJ0Q+wAyNyCScF5uYbHlk/ttQKBgGc7UABybiWYs8tukUXBnnyccEiIX7Rm/KEDGY9AFd+ZTeEKPQMzIwc1j4P5tZZib/SwmATFOI0dJp94cjeRnkJt6c8yWe9soAiivIHY93eBfSINF2tuCfkzXnCvuAsx5sUzBffVN36INFMsrwbhCpqYAfmb+ol5jw17dYW3BdrBAoGBAL8V9neFJ42DWKekJxJ6Q2qLyhxJ9hIBd6Y0v6q3HZ3y+frIVayzcDOYWmce0TzHGszNhHsJi5fZUNl2QfCVf5Hbx15QxQbo0OTNDPboBBlKhYAf/E6Z8nYNKA9ihCEuTSr3biu2XPBPJg+OsWMvWX1VroYYN7mx6XMDvESta2Bu";
    const TEST_ORG_KEY_B64: &str = "DKFzL6od/KUMKrMwLC8ISL2QoFJja2VN2BWzwrNgqWPDf+fMt2S97jLoVu10MPwzyef8hgt8YV+HGaxi7NLKUhgCcPk46k+jKgW9CJ9xEOwGSAyn1QgrMpY7VJxfL2waAh0yvX+GJOKLqgTOu6dyMf4wf7UFlUDWN3G7/6y6SROdkfZQezCS3saLG9ECNgxIjtTijIPT+bgBlRZomlcAa5LdEiuKYROti5kHSe0P1FW5qqWAJrBkbvvk3gZXIgl5BjvfA1NkEKb/QigpvvFcOBq0qj5bj3rvgCuG8LNfHOgvwtPxy5kXtykVCHgg6Mv+YT5T1Cbr2v3ylvUlHcwsag==";

    fn test_user_keys() -> crate::locked::Keys {
        let mut v = crate::locked::Vec::new();
        v.extend(std::iter::repeat_n(0x11, 32));
        v.extend(std::iter::repeat_n(0x22, 32));
        crate::locked::Keys::new(v)
    }

    fn protect_private_key(keys: &crate::locked::Keys) -> String {
        use aes::cipher::{
            block_padding, BlockModeEncrypt as _, KeyIvInit as _,
        };
        use hmac::{KeyInit as _, Mac as _};
        let der = crate::base64::decode(TEST_DER_B64).unwrap();
        let padded = der;
        let iv = [0x42_u8; 16];
        let ct = cbc::Encryptor::<aes::Aes256>::new_from_slices(
            keys.enc_key(),
            &iv,
        )
        .unwrap()
        .encrypt_padded_vec::<block_padding::Pkcs7>(&padded);
        let mut mac =
            hmac::Hmac::<sha2::Sha256>::new_from_slice(keys.mac_key())
                .unwrap();
        mac.update(&iv);
        mac.update(&ct);
        format!(
            "2.{}|{}|{}",
            crate::base64::encode(iv),
            crate::base64::encode(&ct),
            crate::base64::encode(mac.finalize().into_bytes().as_slice()),
        )
    }

    fn protected_orgs(
        ids: &[&str],
    ) -> std::collections::HashMap<String, String> {
        ids.iter()
            .map(|id| ((*id).to_string(), format!("4.{TEST_ORG_KEY_B64}")))
            .collect()
    }

    #[test]
    fn test_refresh_org_keys_adds_new_org_while_unlocked() {
        let user_keys = test_user_keys();
        let protected_private_key = protect_private_key(&user_keys);
        let mut org_keys = std::collections::HashMap::new();

        refresh_org_keys(
            &user_keys,
            &protected_private_key,
            &protected_orgs(&["org-a"]),
            &mut org_keys,
        )
        .unwrap();
        assert_eq!(org_keys.len(), 1);
        assert!(org_keys.contains_key("org-a"));

        // a new org shows up on a later sync
        refresh_org_keys(
            &user_keys,
            &protected_private_key,
            &protected_orgs(&["org-a", "org-b"]),
            &mut org_keys,
        )
        .unwrap();
        assert_eq!(org_keys.len(), 2);
        assert_eq!(org_keys["org-b"].enc_key(), &[0xAB_u8; 32]);
        assert_eq!(org_keys["org-b"].mac_key(), &[0xAB_u8; 32]);
    }

    #[test]
    fn test_refresh_org_keys_drops_removed_orgs() {
        let user_keys = test_user_keys();
        let protected_private_key = protect_private_key(&user_keys);
        let mut org_keys = std::collections::HashMap::new();
        refresh_org_keys(
            &user_keys,
            &protected_private_key,
            &protected_orgs(&["org-a", "org-b"]),
            &mut org_keys,
        )
        .unwrap();

        refresh_org_keys(
            &user_keys,
            &protected_private_key,
            &protected_orgs(&["org-b"]),
            &mut org_keys,
        )
        .unwrap();
        assert_eq!(org_keys.len(), 1);
        assert!(org_keys.contains_key("org-b"));
    }

    #[test]
    fn test_refresh_org_keys_skips_undecryptable_org() {
        let user_keys = test_user_keys();
        let protected_private_key = protect_private_key(&user_keys);
        let mut protected = protected_orgs(&["org-a"]);
        protected.insert("org-bad".to_string(), "4.AAAA".to_string());
        let mut org_keys = std::collections::HashMap::new();

        refresh_org_keys(
            &user_keys,
            &protected_private_key,
            &protected,
            &mut org_keys,
        )
        .unwrap();
        assert!(org_keys.contains_key("org-a"));
        assert!(!org_keys.contains_key("org-bad"));
    }

    fn fake_jwt(payload_json: &str) -> String {
        let header = crate::base64::encode_url_safe_no_pad(b"{}");
        let payload =
            crate::base64::encode_url_safe_no_pad(payload_json.as_bytes());
        format!("{header}.{payload}.sig")
    }

    #[test]
    fn test_resolve_user_id_prefers_db_user_id() {
        let token = fake_jwt(r#"{"sub":"jwt-user"}"#);
        let resolved = resolve_user_id(Some("db-user"), &token).unwrap();
        assert_eq!(resolved, "db-user");
    }

    #[test]
    fn test_resolve_user_id_falls_back_to_jwt_sub() {
        let token = fake_jwt(r#"{"sub":"jwt-user"}"#);
        let resolved = resolve_user_id(None, &token).unwrap();
        assert_eq!(resolved, "jwt-user");
    }

    #[test]
    fn test_resolve_user_id_errors_when_missing_in_db_and_token() {
        assert!(matches!(
            resolve_user_id(None, "opaque-token"),
            Err(Error::MissingUserId)
        ));
        let no_sub = fake_jwt(r#"{"iss":"vaultwarden"}"#);
        assert!(matches!(
            resolve_user_id(None, &no_sub),
            Err(Error::MissingUserId)
        ));
        let empty_sub = fake_jwt(r#"{"sub":""}"#);
        assert!(matches!(
            resolve_user_id(None, &empty_sub),
            Err(Error::MissingUserId)
        ));
    }
}
