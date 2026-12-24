//! Saving changes to an existing entry.
//!
//! The changes are made to the cipher as the server returns it, so that
//! everything rbw does not change is sent back untouched.

use crate::migrate::Backend;

use anyhow::Context as _;
use serde_json::Value;

/// A new SSH key pair, already encrypted.
pub struct SshKey {
    pub private_key: String,
    pub public_key: String,
    pub fingerprint: String,
}

/// What to change in an entry. Values are already encrypted.
#[derive(Default)]
pub struct Changes {
    /// `Some(None)` removes the password.
    #[allow(clippy::option_option)]
    pub password: Option<Option<String>>,
    /// `Some(None)` removes the notes.
    #[allow(clippy::option_option)]
    pub notes: Option<Option<String>>,
    pub ssh_key: Option<SshKey>,
    /// Custom fields by position. An existing field only gets the new value;
    /// a position past the end adds the field.
    pub fields: Vec<(usize, crate::db::Field)>,
}

impl Changes {
    pub const fn is_empty(&self) -> bool {
        self.password.is_none()
            && self.notes.is_none()
            && self.ssh_key.is_none()
            && self.fields.is_empty()
    }
}

fn object<'a>(
    cipher: &'a mut Value,
    name: &str,
) -> anyhow::Result<&'a mut serde_json::Map<String, Value>> {
    cipher
        .get_mut(name)
        .and_then(Value::as_object_mut)
        .with_context(|| format!("the entry has no {name} data"))
}

/// Returns the list in `name`, which the server may omit or send as null.
fn list<'a>(
    cipher: &'a mut Value,
    name: &str,
) -> anyhow::Result<&'a mut Vec<Value>> {
    let value = cipher
        .as_object_mut()
        .context("cipher is not an object")?
        .entry(name)
        .or_insert(Value::Null);
    if value.is_null() {
        *value = Value::Array(vec![]);
    }
    value
        .as_array_mut()
        .with_context(|| format!("{name} is not a list"))
}

fn apply(
    cipher: &mut Value,
    changes: &Changes,
    now: &str,
) -> anyhow::Result<()> {
    if let Some(password) = &changes.password {
        let login = object(cipher, "login")?;
        let old = login.insert("password".into(), password.clone().into());
        login.insert("passwordRevisionDate".into(), now.into());
        if let Some(Value::String(old)) = old {
            list(cipher, "passwordHistory")?.insert(
                0,
                serde_json::json!({ "lastUsedDate": now, "password": old }),
            );
        }
    }

    if let Some(notes) = &changes.notes {
        cipher
            .as_object_mut()
            .context("cipher is not an object")?
            .insert("notes".into(), notes.clone().into());
    }

    if let Some(key) = &changes.ssh_key {
        let ssh_key = object(cipher, "sshKey")?;
        for (name, value) in [
            ("privateKey", &key.private_key),
            ("publicKey", &key.public_key),
            ("keyFingerprint", &key.fingerprint),
        ] {
            ssh_key.insert(name.into(), value.clone().into());
        }
    }

    for (position, field) in &changes.fields {
        let fields = list(cipher, "fields")?;
        if let Some(existing) = fields.get_mut(*position) {
            existing
                .as_object_mut()
                .context("custom field is not an object")?
                .insert("value".into(), field.value.clone().into());
        } else {
            fields.push(serde_json::json!({
                "type": field.ty,
                "name": field.name,
                "value": field.value,
                "linkedId": field.linked_id,
            }));
        }
    }

    Ok(())
}

/// Makes `changes` to an entry on the server, keeping everything else and
/// filling in missing URI checksums.
///
/// Nothing is written unless the entry still has the `revision_date` it had
/// when it was read.
pub fn save<B: Backend>(
    backend: &mut B,
    id: &str,
    revision_date: Option<&str>,
    changes: &Changes,
    now: &str,
) -> anyhow::Result<()> {
    let revision_date = revision_date.context(
        "cannot verify the entry's revision date, nothing was saved",
    )?;
    let mut cipher = backend.get(id)?;
    anyhow::ensure!(
        cipher.get("revisionDate").and_then(Value::as_str)
            == Some(revision_date),
        "the entry was changed on the server in the meantime, nothing was \
         saved"
    );

    apply(&mut cipher, changes, now)?;
    let (cipher, checksums) = backend.add_uri_checksums(&cipher)?;
    if checksums.wrong > 0 {
        log::warn!(
            "{} URI checksum(s) do not match, left unchanged",
            checksums.wrong
        );
    }

    // carries `lastKnownRevisionDate`, so the server also rejects a change
    // made since the entry was fetched above
    backend.put(id, &crate::migrate::put_body(&cipher)?)
}

#[cfg(test)]
mod tests;
