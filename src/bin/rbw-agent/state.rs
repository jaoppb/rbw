use sha2::Digest as _;

pub struct State {
    pub priv_key: Option<rbw::locked::Keys>,
    pub org_keys:
        Option<std::collections::HashMap<String, rbw::locked::Keys>>,
    pub timeout: crate::timeout::Timeout,
    pub timeout_duration: std::time::Duration,
    pub sync_timeout: crate::timeout::Timeout,
    pub sync_timeout_duration: std::time::Duration,
    pub notifications_handler: crate::notifications::Handler,
    pub master_password_reprompt: std::collections::HashSet<[u8; 32]>,
    pub master_password_reprompt_initialized: bool,
    // ids of entries that had master password reprompt enabled during the
    // most recent sync (see `set_master_password_reprompt`)
    pub master_password_reprompt_entries: std::collections::HashSet<String>,

    // this is stored here specifically for the use of the ssh agent, because
    // requests made to the ssh agent don't include an environment, and so we
    // can't properly initialize the pinentry process. we work around this by
    // just reusing the last environment we saw being sent to the main agent
    // (there should be at least one in most cases because you need to start
    // the rbw agent in order to make it start serving on the ssh agent
    // socket, and that initial request should come with an environment).
    //
    // we should not use this for any requests on the main agent, those
    // should all send their own environment over.
    pub last_environment: rbw::protocol::Environment,

    #[cfg(feature = "clipboard")]
    pub clipboard: Option<arboard::Clipboard>,
}

impl State {
    pub fn key(&self, org_id: Option<&str>) -> Option<&rbw::locked::Keys> {
        org_id.map_or(self.priv_key.as_ref(), |id| {
            self.org_keys.as_ref().and_then(|h| h.get(id))
        })
    }

    pub fn needs_unlock(&self) -> bool {
        self.priv_key.is_none() || self.org_keys.is_none()
    }

    pub fn set_timeout(&self) {
        self.timeout.set(self.timeout_duration);
    }

    pub fn clear(&mut self) {
        self.priv_key = None;
        self.org_keys = None;
        self.timeout.clear();
    }

    pub fn set_sync_timeout(&self) {
        self.sync_timeout.set(self.sync_timeout_duration);
    }

    // the way we structure the client/agent split in rbw makes the master
    // password reprompt feature a bit complicated to implement - it would be
    // a lot easier to just have the client do the prompting, but that would
    // leave it open to someone reading the cipherstring from the local
    // database and passing it to the agent directly, bypassing the client.
    // the agent is the thing that holds the unlocked secrets, so it also
    // needs to be the thing guarding access to master password reprompt
    // entries. we only pass individual cipherstrings to the agent though, so
    // the agent needs to be able to recognize the cipherstrings that need
    // reprompting, without the additional context of the entry they came
    // from. in addition, because the reprompt state is stored in the sync db
    // in plaintext, we can't just read it from the db directly, because
    // someone could just edit the file on disk before making the request.
    //
    // therefore, the solution we choose here is to keep an in-memory set of
    // cipherstrings that we know correspond to entries with master password
    // reprompt enabled. this set is only updated when the agent itself does
    // a sync, so it can't be bypassed by editing the on-disk file directly.
    // if the agent gets a request for any of those cipherstrings that it saw
    // marked as master password reprompt during the most recent sync, it
    // forces a reprompt.
    pub fn set_master_password_reprompt(
        &mut self,
        entries: &[rbw::db::Entry],
    ) {
        self.master_password_reprompt.clear();
        self.master_password_reprompt_entries = entries
            .iter()
            .filter(|entry| entry.master_password_reprompt())
            .map(|entry| entry.id.clone())
            .collect();

        let mut hasher = sha2::Sha256::new();
        let mut insert = |s: Option<&str>| {
            if let Some(s) = s {
                if !s.is_empty() {
                    hasher.update(s);
                    self.master_password_reprompt
                        .insert(hasher.finalize_reset().into());
                }
            }
        };

        for entry in entries {
            if !entry.master_password_reprompt() {
                continue;
            }

            match &entry.data {
                rbw::db::EntryData::Login { password, totp, .. } => {
                    insert(password.as_deref());
                    insert(totp.as_deref());
                }
                rbw::db::EntryData::Card { number, code, .. } => {
                    insert(number.as_deref());
                    insert(code.as_deref());
                }
                rbw::db::EntryData::Identity {
                    ssn,
                    passport_number,
                    ..
                } => {
                    insert(ssn.as_deref());
                    insert(passport_number.as_deref());
                }
                rbw::db::EntryData::SecureNote => {}
                rbw::db::EntryData::SshKey { private_key, .. } => {
                    insert(private_key.as_deref());
                }
            }

            for field in &entry.fields {
                if field.ty == Some(rbw::api::FieldType::Hidden) {
                    insert(field.value.as_deref());
                }
            }
        }

        self.master_password_reprompt_initialized = true;
    }

    pub fn entry_needs_reprompt(&self, entry_id: &str) -> bool {
        self.master_password_reprompt_entries.contains(entry_id)
    }

    pub fn master_password_reprompt_initialized(&self) -> bool {
        self.master_password_reprompt_initialized
    }

    pub fn last_environment(&self) -> &rbw::protocol::Environment {
        &self.last_environment
    }

    pub fn set_last_environment(
        &mut self,
        environment: rbw::protocol::Environment,
    ) {
        self.last_environment = environment;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entry(id: &str, reprompt: bool) -> rbw::db::Entry {
        rbw::db::Entry {
            id: id.to_string(),
            org_id: None,
            folder: None,
            folder_id: None,
            name: "n".to_string(),
            data: rbw::db::EntryData::SshKey {
                private_key: Some("priv".to_string()),
                public_key: None,
                fingerprint: None,
            },
            fields: vec![],
            notes: None,
            history: vec![],
            key: None,
            master_password_reprompt: if reprompt {
                rbw::api::CipherRepromptType::Password
            } else {
                rbw::api::CipherRepromptType::None
            },
            favorite: None,
            collection_ids: None,
            creation_date: None,
            revision_date: None,
        }
    }

    #[tokio::test]
    async fn reprompt_entry_ids_come_from_synced_entries() {
        let (timeout, _rx) = crate::timeout::Timeout::new();
        let (sync_timeout, _rx2) = crate::timeout::Timeout::new();
        let mut state = State {
            priv_key: None,
            org_keys: None,
            timeout,
            timeout_duration: std::time::Duration::from_secs(60),
            sync_timeout,
            sync_timeout_duration: std::time::Duration::from_secs(60),
            notifications_handler: crate::notifications::Handler::new(),
            master_password_reprompt: std::collections::HashSet::new(),
            master_password_reprompt_entries: std::collections::HashSet::new(
            ),
            master_password_reprompt_initialized: false,
            last_environment: rbw::protocol::Environment::default(),
            #[cfg(feature = "clipboard")]
            clipboard: None,
        };
        state.set_master_password_reprompt(&[
            entry("locked", true),
            entry("open", false),
        ]);
        assert!(state.entry_needs_reprompt("locked"));
        assert!(!state.entry_needs_reprompt("open"));
        assert!(!state.entry_needs_reprompt("unknown"));

        // a later sync replaces the set
        state.set_master_password_reprompt(&[entry("open", false)]);
        assert!(!state.entry_needs_reprompt("locked"));
    }
}
