//! Migration of entries to per-item keys, keeping attachments readable and
//! URIs visible.
//!
//! The order of the writes is chosen so that stopping after any of them leaves
//! every file readable by a later run:
//!
//! 1. Files with no key of their own are uploaded again with one, wrapped with
//!    the key the entry uses now, and read back.
//! 2. Attachment keys and names are written again with `attachments2`, to
//!    repair ones left under the account key, and to find out, before anything
//!    depends on it, whether the server stores them at all.
//! 3. The replaced files are deleted.
//! 4. The entry gets its per-item key, and then the attachments are wrapped
//!    with it. If this stops half way, step 2 of a later run finishes it.
//!
//! Official clients hide a URI of an entry with a per-item key unless it has
//! the right checksum. Missing ones are added together with the key, or
//! afterwards on entries that already have one.

use crate::rekey::{Rewrapped, RewrappedFile, UriChecksums};

use anyhow::Context as _;
use serde_json::Value;

/// The server and agent operations a migration needs.
pub trait Backend {
    /// All ciphers of the vault, as returned by the server.
    fn list(&mut self) -> anyhow::Result<Vec<Value>>;
    fn get(&mut self, id: &str) -> anyhow::Result<Value>;
    fn put(&mut self, id: &str, body: &Value) -> anyhow::Result<()>;
    fn download(
        &mut self,
        id: &str,
        attachment_id: &str,
    ) -> anyhow::Result<Vec<u8>>;
    fn upload(
        &mut self,
        id: &str,
        file_name: &str,
        key: &str,
        data: &[u8],
    ) -> anyhow::Result<()>;
    fn delete(&mut self, id: &str, attachment_id: &str)
        -> anyhow::Result<()>;

    /// The decrypted name of an entry, for messages.
    fn label(&mut self, cipher: &Value) -> String;
    fn rekey(&mut self, cipher: &Value) -> anyhow::Result<Value>;
    /// The cipher with every missing URI checksum filled in.
    fn add_uri_checksums(
        &mut self,
        cipher: &Value,
    ) -> anyhow::Result<(Value, UriChecksums)>;
    fn rewrap(
        &mut self,
        org_id: Option<&str>,
        entry_key: Option<&str>,
        values: Vec<String>,
    ) -> anyhow::Result<Vec<Option<Rewrapped>>>;
    fn rewrap_file(
        &mut self,
        org_id: Option<&str>,
        entry_key: Option<&str>,
        file_key: Option<&str>,
        data: &[u8],
    ) -> anyhow::Result<Option<RewrappedFile>>;
}

#[derive(Debug, Default, PartialEq, Eq)]
pub struct Summary {
    /// Entries given a per-item key.
    pub migrated: usize,
    /// Entries that had a key, whose attachments or URI checksums were
    /// fixed.
    pub repaired: usize,
    pub failed: usize,
}

struct Attachment {
    id: String,
    file_name: String,
    key: Option<String>,
}

fn str_field<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value.get(name).and_then(Value::as_str)
}

fn attachments(cipher: &Value) -> anyhow::Result<Vec<Attachment>> {
    let Some(list) = cipher.get("attachments").and_then(Value::as_array)
    else {
        return Ok(vec![]);
    };
    list.iter()
        .map(|attachment| {
            Ok(Attachment {
                id: str_field(attachment, "id")
                    .context("attachment has no id")?
                    .to_string(),
                file_name: str_field(attachment, "fileName")
                    .context("attachment has no file name")?
                    .to_string(),
                key: str_field(attachment, "key").map(str::to_string),
            })
        })
        .collect()
}

/// Turns a cipher returned by the server into the body that stores it again
/// unchanged.
pub(crate) fn put_body(cipher: &Value) -> anyhow::Result<Value> {
    let mut body = cipher
        .as_object()
        .context("cipher is not an object")?
        .clone();
    for name in ["attachments", "data", "object"] {
        body.remove(name);
    }
    if body.get("key").is_some_and(Value::is_null) {
        body.remove("key");
    }
    if let Some(date) = body.get("revisionDate").cloned() {
        body.insert("lastKnownRevisionDate".to_string(), date);
    }
    Ok(Value::Object(body))
}

/// A file with no key of its own that has to be uploaded again.
struct Replacement {
    original: String,
    file_name: Rewrapped,
    file: RewrappedFile,
}

#[derive(Default)]
struct Plan {
    replacements: Vec<Replacement>,
    /// Number of attachments whose key or name is under the wrong key.
    broken: usize,
    uris: UriChecksums,
}

fn has_uris(cipher: &Value) -> bool {
    cipher
        .get("login")
        .and_then(|login| login.get("uris"))
        .and_then(Value::as_array)
        .is_some_and(|uris| !uris.is_empty())
}

/// Reads everything that has to be opened, without writing anything. Fails if
/// any attachment cannot be opened, so that its entry is left as it is.
fn plan<B: Backend>(backend: &mut B, cipher: &Value) -> anyhow::Result<Plan> {
    let id = str_field(cipher, "id").context("cipher has no id")?;
    let org_id = str_field(cipher, "organizationId");
    let entry_key = str_field(cipher, "key");
    let mut plan = Plan::default();

    if has_uris(cipher) {
        plan.uris = backend.add_uri_checksums(cipher)?.1;
        // without a key the URI still shows; with one it would be hidden
        anyhow::ensure!(
            entry_key.is_some() || plan.uris.wrong == 0,
            "{} URI checksum(s) do not match",
            plan.uris.wrong
        );
    }

    for attachment in attachments(cipher)? {
        let mut values = vec![attachment.file_name.clone()];
        values.extend(attachment.key.clone());
        let mut rewrapped = backend.rewrap(org_id, entry_key, values)?;
        anyhow::ensure!(
            rewrapped.iter().all(Option::is_some),
            "no known key opens attachment {}",
            attachment.id
        );
        let current = rewrapped.iter().flatten().all(|r| r.current);

        if attachment.key.is_some() {
            if !current {
                plan.broken += 1;
            }
            continue;
        }

        let data = backend.download(id, &attachment.id)?;
        let file = backend
            .rewrap_file(org_id, entry_key, None, &data)?
            .with_context(|| {
                format!("no known key opens attachment {}", attachment.id)
            })?;
        if entry_key.is_none() || !file.current || !current {
            plan.replacements.push(Replacement {
                original: attachment.id,
                file_name: rewrapped.remove(0).context("no file name")?,
                file,
            });
        }
    }

    Ok(plan)
}

fn describe(entry_key: Option<&str>, plan: &Plan) -> String {
    let mut actions = vec![];
    if entry_key.is_none() {
        actions.push("add a per-item key".to_string());
    }
    if !plan.replacements.is_empty() {
        actions.push(format!(
            "re-encrypt and upload again {} attachment(s)",
            plan.replacements.len()
        ));
    }
    if plan.broken > 0 {
        actions.push(format!("repair {} attachment(s)", plan.broken));
    }
    if plan.uris.added > 0 {
        actions.push(format!("add {} URI checksum(s)", plan.uris.added));
    }
    actions.join(", ")
}

/// Whether the file of an attachment opens and has the given digest.
fn holds<B: Backend>(
    backend: &mut B,
    cipher: &Value,
    attachment: &Attachment,
    digest: &str,
) -> bool {
    let Some(id) = str_field(cipher, "id") else {
        return false;
    };
    let Ok(data) = backend.download(id, &attachment.id) else {
        return false;
    };
    matches!(
        backend.rewrap_file(
            str_field(cipher, "organizationId"),
            str_field(cipher, "key"),
            attachment.key.as_deref(),
            &data,
        ),
        Ok(Some(file)) if file.digest == digest
    )
}

/// Returns whether there is a readable attachment with a key of its own that
/// holds the same file under the same name as `replacement`.
fn has_copy<B: Backend>(
    backend: &mut B,
    cipher: &Value,
    replacement: &Replacement,
) -> anyhow::Result<bool> {
    for attachment in attachments(cipher)? {
        if attachment.key.is_none() {
            continue;
        }
        let name = backend.rewrap(
            str_field(cipher, "organizationId"),
            str_field(cipher, "key"),
            vec![attachment.file_name.clone()],
        )?;
        let same_name = matches!(
            name.first(),
            Some(Some(name)) if name.digest == replacement.file_name.digest
        );
        if same_name
            && holds(backend, cipher, &attachment, &replacement.file.digest)
        {
            return Ok(true);
        }
    }
    Ok(false)
}

fn upload<B: Backend>(
    backend: &mut B,
    id: &str,
    replacement: &Replacement,
) -> anyhow::Result<()> {
    let cipher = backend.get(id)?;
    if has_copy(backend, &cipher, replacement)? {
        return Ok(());
    }

    let before: std::collections::HashSet<_> =
        attachments(&cipher)?.into_iter().map(|a| a.id).collect();
    let data = crate::base64::decode(&replacement.file.data)
        .context("failed to decode re-encrypted file")?;
    backend
        .upload(
            id,
            &replacement.file_name.value,
            &replacement.file.key,
            &data,
        )
        .context("failed to upload the re-encrypted file")?;

    let cipher = backend.get(id)?;
    let new = attachments(&cipher)?
        .into_iter()
        .find(|a| !before.contains(&a.id))
        .context("the server did not keep the uploaded file")?;
    if !holds(backend, &cipher, &new, &replacement.file.digest) {
        if let Err(e) = backend.delete(id, &new.id) {
            log::warn!("failed to delete the bad upload {}: {e:#}", new.id);
        }
        anyhow::bail!("the uploaded file does not match the original");
    }
    Ok(())
}

/// Wraps every attachment that has a key with the current key of the entry,
/// and checks that the server stored the result.
fn rewrap_attachments<B: Backend>(
    backend: &mut B,
    id: &str,
) -> anyhow::Result<()> {
    let cipher = backend.get(id)?;
    let org_id = str_field(&cipher, "organizationId");
    let entry_key = str_field(&cipher, "key");

    let mut sent = serde_json::Map::new();
    for attachment in attachments(&cipher)? {
        let Some(key) = attachment.key else {
            continue;
        };
        let rewrapped = backend.rewrap(
            org_id,
            entry_key,
            vec![attachment.file_name, key],
        )?;
        let [Some(file_name), Some(key)] = rewrapped.as_slice() else {
            anyhow::bail!("no known key opens attachment {}", attachment.id);
        };
        sent.insert(
            attachment.id,
            serde_json::json!({
                "fileName": file_name.value,
                "key": key.value,
            }),
        );
    }
    if sent.is_empty() {
        return Ok(());
    }

    let mut body = put_body(&cipher)?;
    body["attachments2"] = Value::Object(sent.clone());
    backend.put(id, &body)?;

    let stored = attachments(&backend.get(id)?)?;
    for (attachment_id, values) in &sent {
        let kept = stored.iter().any(|a| {
            &a.id == attachment_id
                && Some(a.file_name.as_str()) == str_field(values, "fileName")
                && a.key.as_deref() == str_field(values, "key")
        });
        anyhow::ensure!(
            kept,
            "the server did not store the new key of attachment \
             {attachment_id} (no attachments2 support?)"
        );
    }
    Ok(())
}

fn add_item_key<B: Backend>(backend: &mut B, id: &str) -> anyhow::Result<()> {
    let cipher = backend.get(id)?;
    anyhow::ensure!(
        attachments(&cipher)?.iter().all(|a| a.key.is_some()),
        "an attachment without a key appeared during the migration"
    );
    let rekeyed = backend.rekey(&cipher)?;
    backend.put(id, &put_body(&rekeyed)?)?;
    anyhow::ensure!(
        str_field(&backend.get(id)?, "key") == str_field(&rekeyed, "key"),
        "the server did not store the new entry key"
    );
    Ok(())
}

/// Adds missing URI checksums to an entry that already has its key.
fn repair_uris<B: Backend>(backend: &mut B, id: &str) -> anyhow::Result<()> {
    let cipher = backend.get(id)?;
    let (repaired, checksums) = backend.add_uri_checksums(&cipher)?;
    if checksums.added == 0 {
        return Ok(());
    }
    backend.put(id, &put_body(&repaired)?)?;
    let stored = backend.get(id)?;
    anyhow::ensure!(
        backend.add_uri_checksums(&stored)?.1.added == 0,
        "the server did not store the URI checksums"
    );
    Ok(())
}

fn apply<B: Backend>(
    backend: &mut B,
    cipher: &Value,
    plan: &Plan,
) -> anyhow::Result<()> {
    let id = str_field(cipher, "id").context("cipher has no id")?;
    let keyed = str_field(cipher, "key").is_some();

    for replacement in &plan.replacements {
        upload(backend, id, replacement)?;
    }
    if !keyed || plan.broken > 0 {
        rewrap_attachments(backend, id)?;
    }
    for replacement in &plan.replacements {
        backend
            .delete(id, &replacement.original)
            .context("failed to delete the replaced file")?;
    }
    if keyed && plan.uris.added > 0 {
        repair_uris(backend, id)?;
    }
    if !keyed {
        add_item_key(backend, id)?;
        rewrap_attachments(backend, id)?;
    }
    Ok(())
}

/// Entry types rbw knows: login, secure note, card, identity and SSH key.
fn is_supported(cipher: &Value) -> bool {
    cipher.get("deletedDate").is_none_or(Value::is_null)
        && matches!(cipher.get("type").and_then(Value::as_u64), Some(1..=5))
}

/// Gives every entry without a per-item key one, and repairs broken ones.
///
/// Repairs cover attachments that an earlier migration left under the account
/// key, and missing URI checksums. With `dry_run`, only reports what would be
/// done.
pub fn migrate_keys<B: Backend>(
    backend: &mut B,
    dry_run: bool,
    out: &mut impl std::io::Write,
) -> anyhow::Result<Summary> {
    let mut summary = Summary::default();

    for cipher in backend.list()? {
        if !is_supported(&cipher) {
            continue;
        }
        let entry_key = str_field(&cipher, "key");
        let has_attachments =
            attachments(&cipher).map_or(true, |a| !a.is_empty());
        if entry_key.is_some() && !has_attachments && !has_uris(&cipher) {
            continue;
        }
        let id = str_field(&cipher, "id")
            .context("cipher has no id")?
            .to_string();
        let label = backend.label(&cipher);

        let res = plan(backend, &cipher).and_then(|plan| {
            if plan.uris.wrong > 0 {
                let message = format!(
                    "{} URI checksum(s) do not match, left unchanged",
                    plan.uris.wrong
                );
                log::warn!("{id} ({label}): {message}");
                if dry_run {
                    writeln!(out, "{id}\t{label}\t{message}")?;
                }
            }
            if entry_key.is_some()
                && plan.broken == 0
                && plan.replacements.is_empty()
                && plan.uris.added == 0
            {
                return Ok(false);
            }
            if dry_run {
                writeln!(
                    out,
                    "{id}\t{label}\t{}",
                    describe(entry_key, &plan)
                )?;
            } else {
                apply(backend, &cipher, &plan)?;
                log::info!("{id} ({label}): {}", describe(entry_key, &plan));
            }
            Ok(true)
        });

        match res {
            Ok(false) => {}
            Ok(true) if entry_key.is_none() => summary.migrated += 1,
            Ok(true) => summary.repaired += 1,
            Err(e) => {
                log::warn!("skipping {id} ({label}): {e:#}");
                if dry_run {
                    writeln!(out, "{id}\t{label}\tcannot migrate: {e:#}")?;
                }
                summary.failed += 1;
            }
        }
    }

    if dry_run {
        writeln!(
            out,
            "would migrate {} entries and repair {}",
            summary.migrated, summary.repaired
        )?;
    } else {
        writeln!(
            out,
            "migrated {} entries and repaired {}",
            summary.migrated, summary.repaired
        )?;
    }

    Ok(summary)
}

#[cfg(test)]
mod tests;
