use anyhow::Context as _;
use rand::Rng as _;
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

fn generate_item_key(
    keys: &rbw::locked::Keys,
) -> anyhow::Result<(rbw::locked::Keys, String)> {
    let mut raw = rbw::locked::Vec::new();
    raw.extend(std::iter::repeat_n(0, 64));
    rand::rng().fill_bytes(raw.data_mut());
    let enc_key =
        rbw::cipherstring::CipherString::encrypt_symmetric(keys, raw.data())
            .context("failed to encrypt individual item encryption key")?
            .to_string();
    Ok((rbw::locked::Keys::new(raw), enc_key))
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
    let (_, key) = generate_item_key(keys)?;
    sock.send(&rbw::protocol::Response::GenerateKey { key })
        .await?;

    Ok(())
}

fn rekey_cipherstring(
    cipherstring: &str,
    keys: &rbw::locked::Keys,
    item_keys: &rbw::locked::Keys,
) -> anyhow::Result<String> {
    let parsed = rbw::cipherstring::CipherString::new(cipherstring)
        .context("failed to parse encrypted secret")?;
    let plaintext = zeroize::Zeroizing::new(
        parsed
            .decrypt_symmetric(keys, None)
            .context("failed to decrypt encrypted secret")?,
    );
    let reencrypted = rbw::cipherstring::CipherString::encrypt_symmetric(
        item_keys, &plaintext,
    )
    .context("failed to re-encrypt secret with item key")?;
    Ok(reencrypted.to_string())
}

fn rekey_opt(
    value: Option<&str>,
    keys: &rbw::locked::Keys,
    item_keys: &rbw::locked::Keys,
) -> anyhow::Result<Option<String>> {
    value
        .map(|s| rekey_cipherstring(s, keys, item_keys))
        .transpose()
}

fn rekey_entry_data(
    data: &rbw::db::EntryData,
    keys: &rbw::locked::Keys,
    item_keys: &rbw::locked::Keys,
) -> anyhow::Result<rbw::db::EntryData> {
    match data {
        rbw::db::EntryData::Login {
            username,
            password,
            totp,
            uris,
        } => Ok(rbw::db::EntryData::Login {
            username: rekey_opt(username.as_deref(), keys, item_keys)?,
            password: rekey_opt(password.as_deref(), keys, item_keys)?,
            totp: rekey_opt(totp.as_deref(), keys, item_keys)?,
            uris: uris
                .iter()
                .map(|uri| {
                    Ok(rbw::db::Uri {
                        uri: rekey_cipherstring(&uri.uri, keys, item_keys)?,
                        match_type: uri.match_type,
                    })
                })
                .collect::<anyhow::Result<_>>()?,
        }),
        rbw::db::EntryData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => Ok(rbw::db::EntryData::Card {
            cardholder_name: rekey_opt(
                cardholder_name.as_deref(),
                keys,
                item_keys,
            )?,
            number: rekey_opt(number.as_deref(), keys, item_keys)?,
            brand: rekey_opt(brand.as_deref(), keys, item_keys)?,
            exp_month: rekey_opt(exp_month.as_deref(), keys, item_keys)?,
            exp_year: rekey_opt(exp_year.as_deref(), keys, item_keys)?,
            code: rekey_opt(code.as_deref(), keys, item_keys)?,
        }),
        rbw::db::EntryData::Identity {
            title,
            first_name,
            middle_name,
            last_name,
            address1,
            address2,
            address3,
            city,
            state,
            postal_code,
            country,
            phone,
            email,
            ssn,
            license_number,
            passport_number,
            username,
        } => Ok(rbw::db::EntryData::Identity {
            title: rekey_opt(title.as_deref(), keys, item_keys)?,
            first_name: rekey_opt(first_name.as_deref(), keys, item_keys)?,
            middle_name: rekey_opt(middle_name.as_deref(), keys, item_keys)?,
            last_name: rekey_opt(last_name.as_deref(), keys, item_keys)?,
            address1: rekey_opt(address1.as_deref(), keys, item_keys)?,
            address2: rekey_opt(address2.as_deref(), keys, item_keys)?,
            address3: rekey_opt(address3.as_deref(), keys, item_keys)?,
            city: rekey_opt(city.as_deref(), keys, item_keys)?,
            state: rekey_opt(state.as_deref(), keys, item_keys)?,
            postal_code: rekey_opt(postal_code.as_deref(), keys, item_keys)?,
            country: rekey_opt(country.as_deref(), keys, item_keys)?,
            phone: rekey_opt(phone.as_deref(), keys, item_keys)?,
            email: rekey_opt(email.as_deref(), keys, item_keys)?,
            ssn: rekey_opt(ssn.as_deref(), keys, item_keys)?,
            license_number: rekey_opt(
                license_number.as_deref(),
                keys,
                item_keys,
            )?,
            passport_number: rekey_opt(
                passport_number.as_deref(),
                keys,
                item_keys,
            )?,
            username: rekey_opt(username.as_deref(), keys, item_keys)?,
        }),
        rbw::db::EntryData::SecureNote => Ok(rbw::db::EntryData::SecureNote),
        rbw::db::EntryData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } => Ok(rbw::db::EntryData::SshKey {
            private_key: rekey_opt(private_key.as_deref(), keys, item_keys)?,
            public_key: rekey_opt(public_key.as_deref(), keys, item_keys)?,
            fingerprint: rekey_opt(fingerprint.as_deref(), keys, item_keys)?,
        }),
    }
}

fn rekey_entry_with_keys(
    entry: &rbw::db::Entry,
    keys: &rbw::locked::Keys,
) -> anyhow::Result<rbw::db::Entry> {
    if entry.key.is_some() {
        return Err(anyhow::anyhow!(
            "entry already has an individual encryption key"
        ));
    }

    let (item_keys, enc_item_key) = generate_item_key(keys)?;
    let name = rekey_cipherstring(&entry.name, keys, &item_keys)?;
    let notes = rekey_opt(entry.notes.as_deref(), keys, &item_keys)?;
    let data = rekey_entry_data(&entry.data, keys, &item_keys)?;
    let fields = entry
        .fields
        .iter()
        .map(|field| {
            Ok(rbw::db::Field {
                ty: field.ty,
                name: rekey_opt(field.name.as_deref(), keys, &item_keys)?,
                value: rekey_opt(field.value.as_deref(), keys, &item_keys)?,
                linked_id: field.linked_id,
            })
        })
        .collect::<anyhow::Result<_>>()?;
    let history = entry
        .history
        .iter()
        .map(|h| {
            Ok(rbw::db::HistoryEntry {
                last_used_date: h.last_used_date.clone(),
                password: rekey_cipherstring(&h.password, keys, &item_keys)?,
            })
        })
        .collect::<anyhow::Result<_>>()?;

    Ok(rbw::db::Entry {
        id: entry.id.clone(),
        org_id: entry.org_id.clone(),
        folder: entry.folder.clone(),
        folder_id: entry.folder_id.clone(),
        name,
        data,
        fields,
        notes,
        history,
        key: Some(enc_item_key),
        master_password_reprompt: entry.master_password_reprompt,
        favorite: entry.favorite,
        collection_ids: entry.collection_ids.clone(),
        creation_date: entry.creation_date.clone(),
        revision_date: entry.revision_date.clone(),
    })
}

pub async fn rekey_entry(
    sock: &mut crate::sock::Sock,
    state: std::sync::Arc<tokio::sync::Mutex<crate::state::State>>,
    entry: &rbw::db::Entry,
) -> anyhow::Result<()> {
    let state = state.lock().await;
    let Some(keys) = state.key(entry.org_id.as_deref()) else {
        return Err(anyhow::anyhow!(
            "failed to find encryption keys in in-memory state"
        ));
    };
    let rekeyed = rekey_entry_with_keys(entry, keys)?;
    sock.send(&rbw::protocol::Response::RekeyEntry { entry: rekeyed })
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
    use super::{generate_item_key, rekey_entry_with_keys, unwrap_entry_key};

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

    fn dec(
        keys: &rbw::locked::Keys,
        entry_key: Option<&rbw::locked::Keys>,
        cipherstring: &str,
    ) -> String {
        let cs = rbw::cipherstring::CipherString::new(cipherstring).unwrap();
        String::from_utf8(cs.decrypt_symmetric(keys, entry_key).unwrap())
            .unwrap()
    }

    #[test]
    fn test_generate_item_key_is_valid_and_unique() {
        let user_keys = make_keys(0x11);
        let (item_keys_1, enc_1) = generate_item_key(&user_keys).unwrap();
        let (item_keys_2, enc_2) = generate_item_key(&user_keys).unwrap();
        assert_ne!(enc_1, enc_2);
        assert_ne!(item_keys_1.enc_key(), item_keys_2.enc_key());

        let unwrapped =
            unwrap_entry_key(&user_keys, Some(&enc_1)).unwrap().unwrap();
        assert_eq!(unwrapped.enc_key(), item_keys_1.enc_key());
        assert_eq!(unwrapped.mac_key(), item_keys_1.mac_key());
    }

    fn make_login_entry(user_keys: &rbw::locked::Keys) -> rbw::db::Entry {
        rbw::db::Entry {
            id: "entry-1".to_string(),
            org_id: None,
            folder: Some(enc(user_keys, "work")),
            folder_id: Some("folder-1".to_string()),
            name: enc(user_keys, "example"),
            data: rbw::db::EntryData::Login {
                username: Some(enc(user_keys, "alice")),
                password: Some(enc(user_keys, "s3cr3t")),
                totp: Some(enc(user_keys, "JBSWY3DPEHPK3PXP")),
                uris: vec![rbw::db::Uri {
                    uri: enc(user_keys, "https://example.com"),
                    match_type: Some(rbw::api::UriMatchType::Host),
                }],
            },
            fields: vec![rbw::db::Field {
                ty: Some(rbw::api::FieldType::Text),
                name: Some(enc(user_keys, "pin")),
                value: Some(enc(user_keys, "1234")),
                linked_id: None,
            }],
            notes: Some(enc(user_keys, "some notes")),
            history: vec![rbw::db::HistoryEntry {
                last_used_date: "2025-01-01T00:00:00Z".to_string(),
                password: enc(user_keys, "old-pw"),
            }],
            key: None,
            master_password_reprompt: rbw::api::CipherRepromptType::Password,
            favorite: None,
            collection_ids: None,
            creation_date: None,
            revision_date: None,
        }
    }

    #[test]
    fn test_rekey_entry_login_round_trips_all_fields() {
        let user_keys = make_keys(0x11);
        let entry = make_login_entry(&user_keys);

        let rekeyed = rekey_entry_with_keys(&entry, &user_keys).unwrap();
        let item_keys = unwrap_entry_key(&user_keys, rekeyed.key.as_deref())
            .unwrap()
            .unwrap();

        assert_eq!(
            dec(&user_keys, Some(&item_keys), &rekeyed.name),
            "example"
        );
        assert!(rbw::cipherstring::CipherString::new(&rekeyed.name)
            .unwrap()
            .decrypt_symmetric(&user_keys, None)
            .is_err());
        assert_eq!(
            dec(
                &user_keys,
                Some(&item_keys),
                rekeyed.notes.as_deref().unwrap()
            ),
            "some notes"
        );
        if let rbw::db::EntryData::Login {
            username,
            password,
            totp,
            uris,
        } = &rekeyed.data
        {
            assert_eq!(
                dec(
                    &user_keys,
                    Some(&item_keys),
                    username.as_deref().unwrap()
                ),
                "alice"
            );
            assert_eq!(
                dec(
                    &user_keys,
                    Some(&item_keys),
                    password.as_deref().unwrap()
                ),
                "s3cr3t"
            );
            assert_eq!(
                dec(&user_keys, Some(&item_keys), totp.as_deref().unwrap()),
                "JBSWY3DPEHPK3PXP"
            );
            assert_eq!(
                dec(&user_keys, Some(&item_keys), &uris[0].uri),
                "https://example.com"
            );
            assert_eq!(
                uris[0].match_type,
                Some(rbw::api::UriMatchType::Host)
            );
        } else {
            panic!("expected Login");
        }
        assert_eq!(
            dec(
                &user_keys,
                Some(&item_keys),
                rekeyed.fields[0].name.as_deref().unwrap()
            ),
            "pin"
        );
        assert_eq!(
            dec(
                &user_keys,
                Some(&item_keys),
                rekeyed.fields[0].value.as_deref().unwrap()
            ),
            "1234"
        );
        assert_eq!(
            dec(&user_keys, Some(&item_keys), &rekeyed.history[0].password),
            "old-pw"
        );
        assert_eq!(
            rekeyed.master_password_reprompt,
            rbw::api::CipherRepromptType::Password
        );
        assert_eq!(rekeyed.folder, entry.folder);
    }

    #[test]
    fn test_rekey_entry_ssh_key_round_trips() {
        let user_keys = make_keys(0x11);
        let entry = rbw::db::Entry {
            id: "ssh-1".to_string(),
            org_id: None,
            folder: None,
            folder_id: None,
            name: enc(&user_keys, "my-ssh"),
            data: rbw::db::EntryData::SshKey {
                private_key: Some(enc(&user_keys, "priv")),
                public_key: Some(enc(&user_keys, "pub")),
                fingerprint: Some(enc(&user_keys, "fp")),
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

        let rekeyed = rekey_entry_with_keys(&entry, &user_keys).unwrap();
        let item_keys = unwrap_entry_key(&user_keys, rekeyed.key.as_deref())
            .unwrap()
            .unwrap();
        if let rbw::db::EntryData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } = &rekeyed.data
        {
            assert_eq!(
                dec(
                    &user_keys,
                    Some(&item_keys),
                    private_key.as_deref().unwrap()
                ),
                "priv"
            );
            assert_eq!(
                dec(
                    &user_keys,
                    Some(&item_keys),
                    public_key.as_deref().unwrap()
                ),
                "pub"
            );
            assert_eq!(
                dec(
                    &user_keys,
                    Some(&item_keys),
                    fingerprint.as_deref().unwrap()
                ),
                "fp"
            );
        } else {
            panic!("expected SshKey");
        }
    }

    #[test]
    fn test_rekey_entry_fails_when_already_keyed_or_undecryptable() {
        let user_keys = make_keys(0x11);
        let wrong_keys = make_keys(0x33);
        let base = rbw::db::Entry {
            id: "e1".to_string(),
            org_id: None,
            folder: None,
            folder_id: None,
            name: enc(&user_keys, "name"),
            data: rbw::db::EntryData::SecureNote,
            fields: vec![],
            notes: None,
            history: vec![],
            key: Some("2.existing".to_string()),
            master_password_reprompt: rbw::api::CipherRepromptType::None,
            favorite: None,
            collection_ids: None,
            creation_date: None,
            revision_date: None,
        };
        assert!(rekey_entry_with_keys(&base, &user_keys).is_err());

        let undecryptable = rbw::db::Entry {
            key: None,
            notes: Some(enc(&wrong_keys, "cannot-decrypt")),
            ..base
        };
        assert!(rekey_entry_with_keys(&undecryptable, &user_keys).is_err());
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
