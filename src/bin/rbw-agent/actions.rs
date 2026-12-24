use anyhow::Context as _;
use sha2::Digest as _;

pub async fn register(
    sock: &mut crate::sock::Sock,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    let db = load_db().await.unwrap_or_else(|_| rbw::db::Db::new());

    if db.needs_login() {
        let url_str = config_base_url().await?;
        let url = reqwest::Url::parse(&url_str)
            .context("failed to parse base url")?;
        let Some(host) = url.host_str() else {
            return Err(anyhow::anyhow!(
                "couldn't find host in rbw base url {url_str}"
            ));
        };

        let email = config_email().await?;

        let mut err_msg = None;
        for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                None
            };
            let client_id = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "API key client__id",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
            )
            .await
            .context("failed to read client_id from pinentry")?;
            let client_secret = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "API key client__secret",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                false,
            )
            .await
            .context("failed to read client_secret from pinentry")?;
            let apikey = rbw::locked::ApiKey::new(client_id, client_secret);
            match rbw::actions::register(&email, apikey.clone()).await {
                Ok(()) => {
                    break;
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to log in to bitwarden instance");
                    }
                    err_msg = Some(message);
                }
                Err(e) => {
                    return Err(e)
                        .context("failed to log in to bitwarden instance")
                }
            }
        }
    }

    respond_ack(sock).await?;

    Ok(())
}

pub async fn login(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    let db = load_db().await.unwrap_or_else(|_| rbw::db::Db::new());

    if db.needs_login() {
        let url_str = config_base_url().await?;
        let url = reqwest::Url::parse(&url_str)
            .context("failed to parse base url")?;
        let Some(host) = url.host_str() else {
            return Err(anyhow::anyhow!(
                "couldn't find host in rbw base url {url_str}"
            ));
        };

        let email = config_email().await?;

        let mut err_msg = None;
        'attempts: for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                None
            };
            let password = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "Master Password",
                &format!("Log in to {host}"),
                err.as_deref(),
                environment,
                true,
            )
            .await
            .context("failed to read password from pinentry")?;
            match rbw::actions::login(&email, password.clone(), None, None)
                .await
            {
                Ok((
                    access_token,
                    refresh_token,
                    kdf,
                    iterations,
                    memory,
                    parallelism,
                    protected_key,
                )) => {
                    let result = LoginResult {
                        access_token,
                        refresh_token,
                        kdf: rbw::actions::KdfConfig {
                            kdf,
                            iterations,
                            memory,
                            parallelism,
                        },
                        protected_key,
                    };
                    login_success(state.clone(), result, password, db, email)
                        .await?;
                    break 'attempts;
                }
                Err(rbw::error::Error::TwoFactorRequired {
                    providers,
                    sso_email_2fa_session_token,
                }) => {
                    let result = login_two_factor(
                        environment,
                        &email,
                        password.clone(),
                        &providers,
                        sso_email_2fa_session_token.as_deref(),
                    )
                    .await?;
                    login_success(state.clone(), result, password, db, email)
                        .await?;
                    break 'attempts;
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to log in to bitwarden instance");
                    }
                    err_msg = Some(message);
                }
                Err(e) => {
                    return Err(e)
                        .context("failed to log in to bitwarden instance")
                }
            }
        }
    }

    respond_ack(sock).await?;

    Ok(())
}

async fn two_factor(
    environment: &rbw::protocol::Environment,
    email: &str,
    password: rbw::locked::Password,
    provider: rbw::api::TwoFactorProviderType,
) -> anyhow::Result<(
    String,
    String,
    rbw::api::KdfType,
    u32,
    Option<u32>,
    Option<u32>,
    String,
)> {
    let mut err_msg = None;
    for i in 1_u8..=3 {
        let err = if i > 1 {
            // this unwrap is safe because we only ever continue the loop if
            // we have set err_msg
            Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
        } else {
            None
        };
        let code = rbw::pinentry::getpin(
            &config_pinentry().await?,
            provider.header(),
            provider.message(),
            err.as_deref(),
            environment,
            provider.grab(),
        )
        .await
        .context("failed to read code from pinentry")?;
        let code = std::str::from_utf8(code.password())
            .context("code was not valid utf8")?;
        match rbw::actions::login(
            email,
            password.clone(),
            Some(code),
            Some(provider),
        )
        .await
        {
            Ok((
                access_token,
                refresh_token,
                kdf,
                iterations,
                memory,
                parallelism,
                protected_key,
            )) => {
                return Ok((
                    access_token,
                    refresh_token,
                    kdf,
                    iterations,
                    memory,
                    parallelism,
                    protected_key,
                ))
            }
            Err(rbw::error::Error::IncorrectPassword { message }) => {
                if i == 3 {
                    return Err(rbw::error::Error::IncorrectPassword {
                        message,
                    })
                    .context("failed to log in to bitwarden instance");
                }
                err_msg = Some(message);
            }
            // can get this if the user passes an empty string
            Err(rbw::error::Error::TwoFactorRequired { .. }) => {
                let message = "TOTP code is not a number".to_string();
                if i == 3 {
                    return Err(rbw::error::Error::IncorrectPassword {
                        message,
                    })
                    .context("failed to log in to bitwarden instance");
                }
                err_msg = Some(message);
            }
            Err(e) => {
                return Err(e)
                    .context("failed to log in to bitwarden instance")
            }
        }
    }

    unreachable!()
}

struct LoginResult {
    access_token: String,
    refresh_token: String,
    kdf: rbw::actions::KdfConfig,
    protected_key: String,
}

async fn login_two_factor(
    environment: &rbw::protocol::Environment,
    email: &str,
    password: rbw::locked::Password,
    providers: &[rbw::api::TwoFactorProviderType],
    sso_email_2fa_session_token: Option<&str>,
) -> anyhow::Result<LoginResult> {
    let supported_types = [
        rbw::api::TwoFactorProviderType::Authenticator,
        rbw::api::TwoFactorProviderType::Yubikey,
        rbw::api::TwoFactorProviderType::Email,
    ];

    for provider in supported_types {
        if providers.contains(&provider) {
            if provider == rbw::api::TwoFactorProviderType::Email {
                if let Some(token) = sso_email_2fa_session_token {
                    rbw::actions::send_two_factor_email(email, token).await?;
                }
            }
            let (
                access_token,
                refresh_token,
                kdf,
                iterations,
                memory,
                parallelism,
                protected_key,
            ) = two_factor(environment, email, password, provider).await?;
            return Ok(LoginResult {
                access_token,
                refresh_token,
                kdf: rbw::actions::KdfConfig {
                    kdf,
                    iterations,
                    memory,
                    parallelism,
                },
                protected_key,
            });
        }
    }
    Err(anyhow::anyhow!(
        "unsupported two factor methods: {providers:?}"
    ))
}

async fn login_success(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    result: LoginResult,
    password: rbw::locked::Password,
    mut db: rbw::db::Db,
    email: String,
) -> anyhow::Result<()> {
    db.access_token = Some(result.access_token);
    db.refresh_token = Some(result.refresh_token);
    db.kdf = Some(result.kdf.kdf);
    db.iterations = Some(result.kdf.iterations);
    db.memory = result.kdf.memory;
    db.parallelism = result.kdf.parallelism;
    db.protected_key = Some(result.protected_key);
    save_db(&db).await?;

    sync(None, state.clone()).await?;
    let db = load_db().await?;

    let Some(protected_private_key) = db.protected_private_key else {
        return Err(anyhow::anyhow!(
            "failed to find protected private key in db"
        ));
    };

    let res = rbw::actions::unlock(
        &email,
        &password,
        result.kdf,
        db.protected_key.as_deref().unwrap_or_default(),
        &protected_private_key,
        &db.protected_org_keys,
    );

    match res {
        Ok((keys, org_keys)) => {
            let mut state = state.lock().await;
            state.priv_key = Some(keys);
            state.org_keys = Some(org_keys);
        }
        Err(e) => return Err(e).context("failed to unlock database"),
    }

    Ok(())
}

async fn unlock_state(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    if state.lock().await.needs_unlock() {
        let db = load_db().await?;

        let Some(kdf) = db.kdf else {
            return Err(anyhow::anyhow!("failed to find kdf type in db"));
        };

        let Some(iterations) = db.iterations else {
            return Err(anyhow::anyhow!(
                "failed to find number of iterations in db"
            ));
        };

        let memory = db.memory;
        let parallelism = db.parallelism;

        let Some(protected_key) = db.protected_key else {
            return Err(anyhow::anyhow!(
                "failed to find protected key in db"
            ));
        };
        let Some(protected_private_key) = db.protected_private_key else {
            return Err(anyhow::anyhow!(
                "failed to find protected private key in db"
            ));
        };

        let email = config_email().await?;

        let mut err_msg = None;
        for i in 1_u8..=3 {
            let err = if i > 1 {
                // this unwrap is safe because we only ever continue the loop
                // if we have set err_msg
                Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
            } else {
                None
            };
            let password = rbw::pinentry::getpin(
                &config_pinentry().await?,
                "Master Password",
                &format!(
                    "Unlock the local database for '{}'",
                    rbw::dirs::profile()
                ),
                err.as_deref(),
                environment,
                true,
            )
            .await
            .context("failed to read password from pinentry")?;
            match rbw::actions::unlock(
                &email,
                &password,
                rbw::actions::KdfConfig {
                    kdf,
                    iterations,
                    memory,
                    parallelism,
                },
                &protected_key,
                &protected_private_key,
                &db.protected_org_keys,
            ) {
                Ok((keys, org_keys)) => {
                    unlock_success(state, keys, org_keys).await?;
                    break;
                }
                Err(rbw::error::Error::IncorrectPassword { message }) => {
                    if i == 3 {
                        return Err(rbw::error::Error::IncorrectPassword {
                            message,
                        })
                        .context("failed to unlock database");
                    }
                    err_msg = Some(message);
                }
                Err(e) => return Err(e).context("failed to unlock database"),
            }
        }
    }

    Ok(())
}

pub async fn unlock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    unlock_state(state, environment).await?;

    respond_ack(sock).await?;

    Ok(())
}

async fn unlock_success(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    keys: rbw::locked::Keys,
    org_keys: std::collections::HashMap<String, rbw::locked::Keys>,
) -> anyhow::Result<()> {
    let mut state = state.lock().await;
    state.priv_key = Some(keys);
    state.org_keys = Some(org_keys);
    Ok(())
}

pub async fn lock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    state.lock().await.clear();

    respond_ack(sock).await?;

    Ok(())
}

pub async fn check_lock(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    if state.lock().await.needs_unlock() {
        return Err(anyhow::anyhow!("agent is locked"));
    }

    respond_ack(sock).await?;

    Ok(())
}

pub async fn sync(
    sock: Option<&mut crate::sock::Sock>,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    let mut db = load_db().await?;

    let access_token = if let Some(access_token) = &db.access_token {
        access_token.clone()
    } else {
        return Err(anyhow::anyhow!("failed to find access token in db"));
    };
    let refresh_token = if let Some(refresh_token) = &db.refresh_token {
        refresh_token.clone()
    } else {
        return Err(anyhow::anyhow!("failed to find refresh token in db"));
    };
    let (
        access_token,
        (
            user_id,
            protected_key,
            protected_private_key,
            protected_org_keys,
            entries,
        ),
    ) = rbw::actions::sync(&access_token, &refresh_token)
        .await
        .context("failed to sync database from server")?;
    state.lock().await.set_master_password_reprompt(&entries);
    if let Some(access_token) = access_token {
        db.access_token = Some(access_token);
    }
    db.user_id = Some(user_id);
    db.protected_key = Some(protected_key);
    db.protected_private_key = Some(protected_private_key);
    db.protected_org_keys = protected_org_keys;
    db.entries = entries;
    save_db(&db).await?;

    {
        let mut state = state.lock().await;
        if let (Some(user_keys), Some(org_keys)) =
            (state.priv_key.clone(), state.org_keys.as_mut())
        {
            if let Err(e) = rbw::actions::refresh_org_keys(
                &user_keys,
                db.protected_private_key.as_deref().unwrap_or_default(),
                &db.protected_org_keys,
                org_keys,
            ) {
                eprintln!("failed to refresh organization keys: {e}");
            }
        }
    }

    if let Err(e) = subscribe_to_notifications(state.clone()).await {
        eprintln!("failed to subscribe to notifications: {e}");
    }

    if let Some(sock) = sock {
        respond_ack(sock).await?;
    }

    Ok(())
}

async fn reprompt_master_password(
    environment: &rbw::protocol::Environment,
) -> anyhow::Result<()> {
    let db = load_db().await?;

    let Some(kdf) = db.kdf else {
        return Err(anyhow::anyhow!("failed to find kdf type in db"));
    };
    let Some(iterations) = db.iterations else {
        return Err(anyhow::anyhow!(
            "failed to find number of iterations in db"
        ));
    };
    let Some(protected_key) = db.protected_key else {
        return Err(anyhow::anyhow!("failed to find protected key in db"));
    };
    let Some(protected_private_key) = db.protected_private_key else {
        return Err(anyhow::anyhow!(
            "failed to find protected private key in db"
        ));
    };

    let email = config_email().await?;
    let mut err_msg = None;
    for i in 1_u8..=3 {
        let err = if i > 1 {
            // this unwrap is safe because we only ever continue the loop
            // if we have set err_msg
            Some(format!("{} (attempt {}/3)", err_msg.unwrap(), i))
        } else {
            None
        };
        let password = rbw::pinentry::getpin(
            &config_pinentry().await?,
            "Master Password",
            "Accessing this entry requires the master password",
            err.as_deref(),
            environment,
            true,
        )
        .await
        .context("failed to read password from pinentry")?;
        match rbw::actions::unlock(
            &email,
            &password,
            rbw::actions::KdfConfig {
                kdf,
                iterations,
                memory: db.memory,
                parallelism: db.parallelism,
            },
            &protected_key,
            &protected_private_key,
            &db.protected_org_keys,
        ) {
            Ok(_) => break,
            Err(rbw::error::Error::IncorrectPassword { message }) => {
                if i == 3 {
                    return Err(rbw::error::Error::IncorrectPassword {
                        message,
                    })
                    .context("failed to unlock database");
                }
                err_msg = Some(message);
            }
            Err(e) => return Err(e).context("failed to unlock database"),
        }
    }
    Ok(())
}

fn unwrap_entry_key(
    keys: &rbw::locked::Keys,
    entry_key: Option<&str>,
) -> anyhow::Result<Option<rbw::locked::Keys>> {
    entry_key
        .map(|entry_key| {
            let key_cipherstring = rbw::cipherstring::CipherString::new(
                entry_key,
            )
            .context("failed to parse individual item encryption key")?;
            Ok(rbw::locked::Keys::new(
                key_cipherstring.decrypt_locked_symmetric(keys).context(
                    "failed to decrypt individual item encryption key",
                )?,
            ))
        })
        .transpose()
}

async fn decrypt_cipher(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<zeroize::Zeroizing<String>> {
    let needs_reprompt = {
        let mut state = state.lock().await;
        if !state.master_password_reprompt_initialized() {
            let db = load_db().await?;
            state.set_master_password_reprompt(&db.entries);
        }
        if state.key(org_id).is_none() {
            return Err(anyhow::anyhow!(
                "failed to find decryption keys in in-memory state"
            ));
        }

        let mut sha256 = sha2::Sha256::new();
        sha256.update(cipherstring);
        let master_password_reprompt: [u8; 32] = sha256.finalize().into();
        state
            .master_password_reprompt
            .contains(&master_password_reprompt)
    };

    if needs_reprompt {
        reprompt_master_password(environment).await?;
    }

    let state = state.lock().await;
    let Some(keys) = state.key(org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find decryption keys in in-memory state"
        ));
    };
    let entry_key = unwrap_entry_key(keys, entry_key)?;

    let cipherstring = rbw::cipherstring::CipherString::new(cipherstring)
        .context("failed to parse encrypted secret")?;
    let bytes = cipherstring
        .decrypt_symmetric(keys, entry_key.as_ref())
        .context("failed to decrypt encrypted secret")?;
    let plaintext = String::from_utf8(bytes).map_err(|e| {
        let _ = zeroize::Zeroizing::new(e.into_bytes());
        anyhow::anyhow!("failed to parse decrypted secret")
    })?;

    Ok(zeroize::Zeroizing::new(plaintext))
}

pub async fn decrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    cipherstring: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<()> {
    let plaintext =
        decrypt_cipher(state, environment, cipherstring, entry_key, org_id)
            .await?;
    respond_decrypt(sock, plaintext.as_str().to_owned()).await?;

    Ok(())
}

pub async fn encrypt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    plaintext: &str,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> anyhow::Result<()> {
    let state = state.lock().await;
    let Some(keys) = state.key(org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    };
    let entry_key = unwrap_entry_key(keys, entry_key)?;
    let cipherstring = rbw::cipherstring::CipherString::encrypt_symmetric(
        entry_key.as_ref().unwrap_or(keys),
        plaintext.as_bytes(),
    )
    .context("failed to encrypt plaintext secret")?;

    respond_encrypt(sock, cipherstring.to_string()).await?;

    Ok(())
}

pub async fn generate_key(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    org_id: Option<&str>,
) -> anyhow::Result<()> {
    let state = state.lock().await;
    let Some(keys) = state.key(org_id) else {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    };
    let (_, key) = rbw::rekey::generate_item_key(keys)?;
    sock.send(&rbw::protocol::Response::GenerateKey { key })
        .await?;

    Ok(())
}

fn org_keys<'a>(
    state: &'a crate::state::State,
    org_id: Option<&str>,
) -> anyhow::Result<&'a rbw::locked::Keys> {
    state
        .key(org_id)
        .context("failed to find encryption keys in in-memory state")
}

pub async fn rekey_cipher(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    org_id: Option<&str>,
    cipher: &str,
) -> anyhow::Result<()> {
    let mut cipher: serde_json::Value =
        serde_json::from_str(cipher).context("failed to parse cipher")?;
    let state = state.lock().await;
    rbw::rekey::rekey_cipher(&mut cipher, org_keys(&state, org_id)?)
        .context("failed to re-encrypt entry")?;
    sock.send(&rbw::protocol::Response::RekeyCipher {
        cipher: cipher.to_string(),
    })
    .await?;

    Ok(())
}

pub async fn add_uri_checksums(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    org_id: Option<&str>,
    cipher: &str,
) -> anyhow::Result<()> {
    let mut cipher: serde_json::Value =
        serde_json::from_str(cipher).context("failed to parse cipher")?;
    let state = state.lock().await;
    let checksums =
        rbw::rekey::add_uri_checksums(&mut cipher, org_keys(&state, org_id)?)
            .context("failed to compute URI checksums")?;
    sock.send(&rbw::protocol::Response::AddUriChecksums {
        cipher: cipher.to_string(),
        checksums,
    })
    .await?;

    Ok(())
}

pub async fn rewrap(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    org_id: Option<&str>,
    entry_key: Option<&str>,
    values: &[String],
) -> anyhow::Result<()> {
    let state = state.lock().await;
    let values =
        rbw::rekey::rewrap(org_keys(&state, org_id)?, entry_key, values)
            .context("failed to re-encrypt attachment keys")?;
    sock.send(&rbw::protocol::Response::Rewrap { values })
        .await?;

    Ok(())
}

pub async fn rewrap_file(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    org_id: Option<&str>,
    entry_key: Option<&str>,
    file_key: Option<&str>,
    data: &str,
) -> anyhow::Result<()> {
    let data =
        rbw::base64::decode(data).context("failed to decode attachment")?;
    let state = state.lock().await;
    let file = rbw::rekey::rewrap_file(
        org_keys(&state, org_id)?,
        entry_key,
        file_key,
        &data,
    )
    .context("failed to re-encrypt attachment")?;
    sock.send(&rbw::protocol::Response::RewrapFile { file })
        .await?;

    Ok(())
}

pub async fn reprompt(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    entry_id: &str,
) -> anyhow::Result<()> {
    let needs_reprompt = {
        let mut state = state.lock().await;
        if !state.master_password_reprompt_initialized() {
            let db = load_db().await?;
            state.set_master_password_reprompt(&db.entries);
        }
        if state.needs_unlock() {
            return Err(anyhow::anyhow!(
                "failed to find decryption keys in in-memory state"
            ));
        }
        state.entry_needs_reprompt(entry_id)
    };

    if needs_reprompt {
        reprompt_master_password(environment).await?;
    }

    respond_ack(sock).await?;

    Ok(())
}

#[cfg(feature = "clipboard")]
pub async fn clipboard_store(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    text: &str,
) -> anyhow::Result<()> {
    let mut state = state.lock().await;
    if let Some(clipboard) = &mut state.clipboard {
        clipboard.set_text(text).map_err(|e| {
            anyhow::anyhow!("couldn't store value to clipboard: {e}")
        })?;
    }

    respond_ack(sock).await?;

    Ok(())
}

#[cfg(not(feature = "clipboard"))]
pub async fn clipboard_store(
    sock: &mut crate::sock::Sock,
    _state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    _text: &str,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Error {
        error: "clipboard not supported".to_string(),
    })
    .await?;

    Ok(())
}

pub async fn version(sock: &mut crate::sock::Sock) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Version {
        version: rbw::protocol::VERSION,
    })
    .await?;

    Ok(())
}

async fn respond_ack(sock: &mut crate::sock::Sock) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Ack).await?;

    Ok(())
}

async fn respond_decrypt(
    sock: &mut crate::sock::Sock,
    plaintext: String,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Decrypt { plaintext })
        .await?;

    Ok(())
}

async fn respond_encrypt(
    sock: &mut crate::sock::Sock,
    cipherstring: String,
) -> anyhow::Result<()> {
    sock.send(&rbw::protocol::Response::Encrypt { cipherstring })
        .await?;

    Ok(())
}

async fn config_email() -> anyhow::Result<String> {
    let config = rbw::config::Config::load_async().await?;
    config.email.map_or_else(
        || Err(anyhow::anyhow!("failed to find email address in config")),
        Ok,
    )
}

async fn load_db() -> anyhow::Result<rbw::db::Db> {
    let config = rbw::config::Config::load_async().await?;
    if let Some(email) = &config.email {
        rbw::db::Db::load_async(&config.server_name(), email)
            .await
            .map_err(anyhow::Error::new)
    } else {
        Err(anyhow::anyhow!("failed to find email address in config"))
    }
}

async fn save_db(db: &rbw::db::Db) -> anyhow::Result<()> {
    let config = rbw::config::Config::load_async().await?;
    if let Some(email) = &config.email {
        db.save_async(&config.server_name(), email)
            .await
            .map_err(anyhow::Error::new)
    } else {
        Err(anyhow::anyhow!("failed to find email address in config"))
    }
}

async fn config_base_url() -> anyhow::Result<String> {
    let config = rbw::config::Config::load_async().await?;
    Ok(config.base_url())
}

async fn config_pinentry() -> anyhow::Result<String> {
    let config = rbw::config::Config::load_async().await?;
    Ok(config.pinentry)
}

pub async fn subscribe_to_notifications(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<()> {
    if state.lock().await.notifications_handler.is_connected() {
        return Ok(());
    }

    let config = rbw::config::Config::load_async()
        .await
        .context("Config is missing")?;
    let email = config.email.clone().context("Config is missing email")?;
    let db = rbw::db::Db::load_async(config.server_name().as_str(), &email)
        .await?;
    let access_token =
        db.access_token.context("Error getting access token")?;

    let websocket_url = format!(
        "{}/hub?access_token={}",
        config.notifications_url(),
        access_token
    )
    .replace("https://", "wss://");

    let mut state = state.lock().await;
    state
        .notifications_handler
        .connect(websocket_url)
        .await
        .err()
        .map_or_else(|| Ok(()), |err| Err(anyhow::anyhow!(err.to_string())))
}

pub async fn get_ssh_public_keys(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
) -> anyhow::Result<Vec<String>> {
    let environment = {
        let state = state.lock().await;
        state.set_timeout();
        state.last_environment().clone()
    };
    unlock_state(state.clone(), &environment).await?;

    let db = load_db().await?;
    let mut pubkeys = Vec::new();

    for entry in db.entries {
        if let rbw::db::EntryData::SshKey {
            public_key: Some(encrypted),
            ..
        } = &entry.data
        {
            match decrypt_cipher(
                state.clone(),
                &environment,
                encrypted,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
            .await
            {
                Ok(plaintext) => pubkeys.push(plaintext.as_str().to_owned()),
                Err(e) => {
                    log::warn!(
                        "skipping SSH key entry {} that failed to decrypt: {e}",
                        entry.id
                    );
                }
            }
        }
    }

    Ok(pubkeys)
}

pub async fn find_ssh_private_key(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    request_public_key: &ssh_key::PublicKey,
) -> anyhow::Result<ssh_key::PrivateKey> {
    let environment = {
        let state = state.lock().await;
        state.set_timeout();
        state.last_environment().clone()
    };
    unlock_state(state.clone(), &environment).await?;

    let db = load_db().await?;
    find_ssh_private_key_in_entries(
        state,
        &environment,
        &db.entries,
        request_public_key,
    )
    .await
}

async fn find_ssh_private_key_in_entries(
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    environment: &rbw::protocol::Environment,
    entries: &[rbw::db::Entry],
    request_public_key: &ssh_key::PublicKey,
) -> anyhow::Result<ssh_key::PrivateKey> {
    let request_bytes = request_public_key
        .to_bytes()
        .map_err(anyhow::Error::new)
        .context("failed to encode requested SSH public key")?;

    for entry in entries {
        if let rbw::db::EntryData::SshKey {
            private_key,
            public_key,
            ..
        } = &entry.data
        {
            let Some(public_key_enc) = public_key else {
                continue;
            };
            let public_key_plaintext = match decrypt_cipher(
                state.clone(),
                environment,
                public_key_enc,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
            .await
            {
                Ok(pt) => pt,
                Err(e) => {
                    log::warn!(
                        "skipping SSH key entry {} that failed to decrypt: {e}",
                        entry.id
                    );
                    continue;
                }
            };
            let parsed_pubkey =
                match ssh_key::PublicKey::from_openssh(&public_key_plaintext)
                {
                    Ok(pk) => pk,
                    Err(e) => {
                        log::warn!(
                        "skipping unparseable SSH public key entry {}: {e}",
                        entry.id
                    );
                        continue;
                    }
                };
            let public_key_bytes = match parsed_pubkey.to_bytes() {
                Ok(bytes) => bytes,
                Err(e) => {
                    log::warn!(
                        "skipping unsupported SSH public key entry {}: {e}",
                        entry.id
                    );
                    continue;
                }
            };

            if public_key_bytes == request_bytes {
                let private_key_enc =
                    private_key.as_ref().ok_or_else(|| {
                        anyhow::anyhow!("Matching entry has no private key")
                    })?;

                let private_key_plaintext = decrypt_cipher(
                    state.clone(),
                    environment,
                    private_key_enc,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                )
                .await?;

                return ssh_key::PrivateKey::from_openssh(
                    private_key_plaintext.as_bytes(),
                )
                .map_err(anyhow::Error::new);
            }
        }
    }

    Err(anyhow::anyhow!("No matching private key found"))
}

#[cfg(test)]
mod tests {
    use super::unwrap_entry_key;

    fn make_keys(seed: u8) -> rbw::locked::Keys {
        let mut vec = rbw::locked::Vec::new();
        vec.extend(std::iter::repeat_n(seed, 64));
        rbw::locked::Keys::new(vec)
    }

    #[test]
    fn test_encrypt_with_entry_key_round_trips() {
        let user_keys = make_keys(0x11);
        let item_keys = make_keys(0x22);
        let mut item_key_bytes = Vec::with_capacity(64);
        item_key_bytes.extend_from_slice(item_keys.enc_key());
        item_key_bytes.extend_from_slice(item_keys.mac_key());

        let enc_item_key =
            rbw::cipherstring::CipherString::encrypt_symmetric(
                &user_keys,
                &item_key_bytes,
            )
            .unwrap()
            .to_string();

        let unwrapped =
            unwrap_entry_key(&user_keys, Some(&enc_item_key)).unwrap();
        let enc_secret = rbw::cipherstring::CipherString::encrypt_symmetric(
            unwrapped.as_ref().unwrap_or(&user_keys),
            b"new-password",
        )
        .unwrap();

        let decrypted = enc_secret
            .decrypt_symmetric(&user_keys, unwrapped.as_ref())
            .unwrap();
        assert_eq!(decrypted, b"new-password");
        assert!(enc_secret.decrypt_symmetric(&user_keys, None).is_err());
    }

    #[test]
    fn test_unwrap_entry_key_fails_loudly_on_invalid_key() {
        let user_keys = make_keys(0x11);
        let wrong_keys = make_keys(0x33);

        assert!(unwrap_entry_key(&user_keys, Some("invalid")).is_err());

        let enc_with_wrong =
            rbw::cipherstring::CipherString::encrypt_symmetric(
                &wrong_keys,
                &[0x44; 64],
            )
            .unwrap()
            .to_string();
        assert!(unwrap_entry_key(&user_keys, Some(&enc_with_wrong)).is_err());
    }

    fn enc(keys: &rbw::locked::Keys, plaintext: &str) -> String {
        rbw::cipherstring::CipherString::encrypt_symmetric(
            keys,
            plaintext.as_bytes(),
        )
        .unwrap()
        .to_string()
    }

    #[tokio::test]
    async fn test_find_ssh_private_key_skips_corrupt_entries() {
        let user_keys = make_keys(0x11);
        let mut rng = rand::rng();
        let sk = ssh_key::PrivateKey::random(
            &mut rng,
            ssh_key::Algorithm::Ed25519,
        )
        .unwrap();
        let pk_openssh = sk.public_key().to_openssh().unwrap();
        let sk_openssh = sk.to_openssh(ssh_key::LineEnding::LF).unwrap();

        let corrupt_entry = rbw::db::Entry {
            id: "corrupt-ssh".to_string(),
            org_id: None,
            folder: None,
            folder_id: None,
            name: enc(&user_keys, "corrupt"),
            data: rbw::db::EntryData::SshKey {
                private_key: Some(enc(&user_keys, "bad-priv")),
                public_key: Some(enc(&user_keys, "not-an-openssh-pubkey")),
                fingerprint: None,
            },
            fields: vec![],
            notes: None,
            history: vec![],
            key: None,
            master_password_reprompt: rbw::api::CipherRepromptType::None,
            favorite: None,
            collection_ids: None,
            creation_date: None,
            revision_date: None,
        };
        let valid_entry = rbw::db::Entry {
            id: "valid-ssh".to_string(),
            org_id: None,
            folder: None,
            folder_id: None,
            name: enc(&user_keys, "valid"),
            data: rbw::db::EntryData::SshKey {
                private_key: Some(enc(&user_keys, &sk_openssh)),
                public_key: Some(enc(&user_keys, &pk_openssh)),
                fingerprint: None,
            },
            fields: vec![],
            notes: None,
            history: vec![],
            key: None,
            master_password_reprompt: rbw::api::CipherRepromptType::None,
            favorite: None,
            collection_ids: None,
            creation_date: None,
            revision_date: None,
        };

        let (timeout, _rx) = crate::timeout::Timeout::new();
        let (sync_timeout, _rx2) = crate::timeout::Timeout::new();
        let state = crate::state::State {
            priv_key: Some(user_keys),
            org_keys: Some(std::collections::HashMap::new()),
            timeout,
            timeout_duration: std::time::Duration::from_secs(60),
            sync_timeout,
            sync_timeout_duration: std::time::Duration::from_secs(60),
            notifications_handler: crate::notifications::Handler::new(),
            master_password_reprompt: std::collections::HashSet::new(),
            master_password_reprompt_entries: std::collections::HashSet::new(
            ),
            master_password_reprompt_initialized: true,
            last_environment: rbw::protocol::Environment::default(),
            #[cfg(feature = "clipboard")]
            clipboard: None,
        };
        let state = std::sync::Arc::new(tokio::sync::Mutex::new(state));
        let entries = vec![corrupt_entry, valid_entry];
        let env = rbw::protocol::Environment::default();

        let found = super::find_ssh_private_key_in_entries(
            state,
            &env,
            &entries,
            sk.public_key(),
        )
        .await
        .unwrap();
        assert_eq!(
            found.public_key().to_bytes().unwrap(),
            sk.public_key().to_bytes().unwrap()
        );
    }
}
