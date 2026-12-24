//! Migration tests against an in-memory server, with real cryptography.

use super::*;

use crate::cipherstring::CipherString;
use crate::locked::Keys;
use crate::rekey::{encrypt_file, generate_item_key, uri_checksum};

use std::collections::{BTreeMap, BTreeSet};

const ORG: &str = "org-1";

fn keys(seed: u8) -> Keys {
    let mut vec = crate::locked::Vec::new();
    vec.extend(std::iter::repeat_n(seed, 64));
    Keys::new(vec)
}

fn vault_keys(org_id: Option<&str>) -> Keys {
    keys(if org_id.is_some() { 0x22 } else { 0x11 })
}

fn enc(keys: &Keys, plaintext: &[u8]) -> String {
    CipherString::encrypt_symmetric(keys, plaintext)
        .unwrap()
        .to_string()
}

fn dec(keys: &Keys, value: &str) -> Option<Vec<u8>> {
    CipherString::new(value)
        .ok()?
        .decrypt_symmetric(keys, None)
        .ok()
}

/// The key clients use for an entry's fields and attachments.
fn target(cipher: &Value) -> Keys {
    let vault = vault_keys(str_field(cipher, "organizationId"));
    let Some(key) = str_field(cipher, "key") else {
        return vault;
    };
    let raw = CipherString::new(key)
        .unwrap()
        .decrypt_locked_symmetric(&vault)
        .unwrap();
    Keys::new(raw)
}

/// Opens an attachment the way an official client does: only through the
/// entry's current key.
fn client_open(
    cipher: &Value,
    attachment: &Value,
    data: &[u8],
) -> Option<(String, Vec<u8>)> {
    let target = target(cipher);
    let name = dec(&target, str_field(attachment, "fileName")?)?;
    let file = match str_field(attachment, "key") {
        Some(key) => {
            let raw = CipherString::new(key)
                .ok()?
                .decrypt_locked_symmetric(&target)
                .ok()?;
            open_file(&Keys::new(raw), data)?
        }
        None => open_file(&target, data)?,
    };
    Some((String::from_utf8(name).unwrap(), file))
}

fn open_file(keys: &Keys, data: &[u8]) -> Option<Vec<u8>> {
    CipherString::Symmetric {
        iv: data[1..17].to_vec(),
        mac: Some(data[17..49].to_vec()),
        ciphertext: data[49..].to_vec(),
    }
    .decrypt_symmetric(keys, None)
    .ok()
}

/// Whether some key the user holds still opens the file, as a later run can.
fn recoverable(cipher: &Value, attachment: &Value, data: &[u8]) -> bool {
    let vault = vault_keys(str_field(cipher, "organizationId"));
    let target = target(cipher);
    let found = [&vault, &target].into_iter().any(|keys| {
        str_field(attachment, "key").map_or_else(
            || open_file(keys, data).is_some(),
            |key| {
                CipherString::new(key)
                    .ok()
                    .and_then(|key| key.decrypt_locked_symmetric(keys).ok())
                    .is_some_and(|raw| {
                        open_file(&Keys::new(raw), data).is_some()
                    })
            },
        )
    });
    found
}

#[derive(Default, Clone)]
struct Server {
    ciphers: BTreeMap<String, Value>,
    files: BTreeMap<String, Vec<u8>>,
    next_id: usize,
    writes: Vec<&'static str>,
    ignore_attachments2: bool,
    /// The client dies right after this many writes: the last one is stored,
    /// but its response is lost.
    die_after: Option<usize>,
    /// Files that must never stop being recoverable.
    originals: BTreeSet<(String, Vec<u8>)>,
}

impl Server {
    fn alive(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.die_after.is_none_or(|n| self.writes.len() < n),
            "interrupted"
        );
        Ok(())
    }

    fn attachments_of(&self, id: &str) -> Vec<Value> {
        self.ciphers[id]["attachments"]
            .as_array()
            .cloned()
            .unwrap_or_default()
    }

    fn written(&mut self, kind: &'static str) -> anyhow::Result<()> {
        self.writes.push(kind);
        let mut found = BTreeSet::new();
        for (id, cipher) in &self.ciphers {
            for attachment in self.attachments_of(id) {
                let data = &self.files[attachment["id"].as_str().unwrap()];
                if recoverable(cipher, &attachment, data) {
                    found.extend(Self::plaintext(cipher, &attachment, data));
                }
            }
        }
        for original in &self.originals {
            assert!(
                found.contains(original),
                "{} lost after {:?}",
                original.0,
                self.writes
            );
        }
        self.alive()
    }

    fn plaintext(
        cipher: &Value,
        attachment: &Value,
        data: &[u8],
    ) -> Option<(String, Vec<u8>)> {
        let vault = vault_keys(str_field(cipher, "organizationId"));
        let target = target(cipher);
        let name = [&target, &vault]
            .into_iter()
            .find_map(|keys| dec(keys, str_field(attachment, "fileName")?))?;
        let file =
            [&target, &vault].into_iter().find_map(
                |keys| match str_field(attachment, "key") {
                    Some(key) => {
                        let raw = CipherString::new(key)
                            .ok()?
                            .decrypt_locked_symmetric(keys)
                            .ok()?;
                        open_file(&Keys::new(raw), data)
                    }
                    None => open_file(keys, data),
                },
            )?;
        Some((String::from_utf8(name).unwrap(), file))
    }

    /// Adds a login, with fields rbw does not model.
    fn entry(&mut self, id: &str, org_id: Option<&str>) {
        let vault = vault_keys(org_id);
        let e = |s: &str| enc(&vault, s.as_bytes());
        self.ciphers.insert(
            id.to_string(),
            serde_json::json!({
                "id": id,
                "type": 1,
                "organizationId": org_id,
                "key": null,
                "name": e(id),
                "notes": e("notes"),
                "revisionDate": "2025-01-01T00:00:00.000000Z",
                "archivedDate": null,
                "somethingNew": { "nested": [e("unmodelled"), 7] },
                "login": {
                    "password": e("hunter2"),
                    "passwordRevisionDate": "2025-01-01T00:00:00.000000Z",
                    "autofillOnPageLoad": true,
                    "uris": [
                        {
                            "uri": e("u"),
                            "uriChecksum": e(&uri_checksum(b"u")),
                        },
                        { "uri": e("v"), "uriChecksum": null },
                    ],
                    "fido2Credentials": [{
                        "credentialId": e("cred"),
                        "keyValue": e("private"),
                        "creationDate": "2025-01-01T00:00:00.000Z",
                    }],
                },
                "passwordHistory": [{ "password": e("old") }],
                "attachments": [],
            }),
        );
    }

    fn push_attachment(
        &mut self,
        id: &str,
        file_name: &str,
        key: Option<&str>,
        data: Vec<u8>,
    ) {
        self.next_id += 1;
        let attachment_id = format!("att-{}", self.next_id);
        self.files.insert(attachment_id.clone(), data);
        let attachment = serde_json::json!({
            "id": attachment_id, "fileName": file_name, "key": key,
        });
        self.ciphers.get_mut(id).unwrap()["attachments"]
            .as_array_mut()
            .unwrap()
            .push(attachment);
    }

    /// Adds an attachment as a client would: under the entry's current key.
    fn attach(&mut self, id: &str, name: &str, keyed: bool) {
        let target = target(&self.ciphers[id]);
        let contents = format!("contents of {id}/{name}").into_bytes();
        let file_name = enc(&target, name.as_bytes());
        let (key, data) = if keyed {
            let (file_keys, wrapped) = generate_item_key(&target).unwrap();
            (Some(wrapped), encrypt_file(&contents, &file_keys).unwrap())
        } else {
            (None, encrypt_file(&contents, &target).unwrap())
        };
        self.push_attachment(id, &file_name, key.as_deref(), data);
        self.originals.insert((name.to_string(), contents));
    }

    /// Does what `migrate keys` in v1.16.0 did to an entry.
    fn migrate_like_1_16_0(&mut self, id: &str) {
        let org_id = self.ciphers[id]["organizationId"]
            .as_str()
            .map(str::to_string);
        let cipher = self.ciphers.get_mut(id).unwrap();
        crate::rekey::rekey_cipher(cipher, &vault_keys(org_id.as_deref()))
            .unwrap();
        for uri in cipher["login"]["uris"].as_array_mut().unwrap() {
            uri.as_object_mut().unwrap().remove("uriChecksum");
        }
    }

    /// What official clients can open: every file, by name.
    fn client_files(&self) -> Vec<Option<(String, Vec<u8>)>> {
        self.ciphers
            .iter()
            .flat_map(|(id, cipher)| {
                self.attachments_of(id).into_iter().map(|a| {
                    let data = &self.files[a["id"].as_str().unwrap()];
                    client_open(cipher, &a, data)
                })
            })
            .collect()
    }

    fn assert_all_open(&self) {
        let files = self.client_files();
        assert_eq!(files.len(), self.originals.len(), "{:?}", self.writes);
        let opened: BTreeSet<_> = files.into_iter().flatten().collect();
        assert_eq!(opened, self.originals, "{:?}", self.writes);
    }

    fn run(&mut self, dry_run: bool) -> (anyhow::Result<Summary>, String) {
        let mut out = vec![];
        let res = migrate_keys(self, dry_run, &mut out);
        (res, String::from_utf8(out).unwrap())
    }

    fn migrate(&mut self) -> Summary {
        self.run(false).0.unwrap()
    }
}

impl Backend for Server {
    fn list(&mut self) -> anyhow::Result<Vec<Value>> {
        self.alive()?;
        Ok(self.ciphers.values().cloned().collect())
    }

    fn get(&mut self, id: &str) -> anyhow::Result<Value> {
        self.alive()?;
        Ok(self.ciphers[id].clone())
    }

    fn put(&mut self, id: &str, body: &Value) -> anyhow::Result<()> {
        self.alive()?;
        assert_eq!(
            body["lastKnownRevisionDate"],
            self.ciphers[id]["revisionDate"]
        );
        // like the server, replace everything the request carries
        let mut new = body.as_object().unwrap().clone();
        new.remove("lastKnownRevisionDate");
        let attachments2 = new.remove("attachments2");
        new.entry("key").or_insert(Value::Null);
        let mut attachments = self.attachments_of(id);
        if let (Some(Value::Object(changes)), false) =
            (attachments2, self.ignore_attachments2)
        {
            for attachment in &mut attachments {
                let change = attachment["id"]
                    .as_str()
                    .and_then(|id| changes.get(id))
                    .cloned();
                if let Some(change) = change {
                    attachment["fileName"] = change["fileName"].clone();
                    attachment["key"] = change["key"].clone();
                }
            }
        }
        new.insert("attachments".to_string(), attachments.into());
        self.ciphers.insert(id.to_string(), Value::Object(new));
        self.written("put")
    }

    fn download(
        &mut self,
        _id: &str,
        attachment_id: &str,
    ) -> anyhow::Result<Vec<u8>> {
        self.alive()?;
        Ok(self.files[attachment_id].clone())
    }

    fn upload(
        &mut self,
        id: &str,
        file_name: &str,
        key: &str,
        data: &[u8],
    ) -> anyhow::Result<()> {
        self.alive()?;
        self.push_attachment(id, file_name, Some(key), data.to_vec());
        self.written("upload")
    }

    fn delete(
        &mut self,
        id: &str,
        attachment_id: &str,
    ) -> anyhow::Result<()> {
        self.alive()?;
        self.ciphers.get_mut(id).unwrap()["attachments"]
            .as_array_mut()
            .unwrap()
            .retain(|a| a["id"] != attachment_id);
        self.written("delete")
    }

    fn label(&mut self, cipher: &Value) -> String {
        str_field(cipher, "id").unwrap().to_string()
    }

    fn rekey(&mut self, cipher: &Value) -> anyhow::Result<Value> {
        let mut cipher = cipher.clone();
        let vault = vault_keys(str_field(&cipher, "organizationId"));
        crate::rekey::rekey_cipher(&mut cipher, &vault)?;
        Ok(cipher)
    }

    fn add_uri_checksums(
        &mut self,
        cipher: &Value,
    ) -> anyhow::Result<(Value, UriChecksums)> {
        let mut cipher = cipher.clone();
        let vault = vault_keys(str_field(&cipher, "organizationId"));
        let checksums = crate::rekey::add_uri_checksums(&mut cipher, &vault)?;
        Ok((cipher, checksums))
    }

    fn rewrap(
        &mut self,
        org_id: Option<&str>,
        entry_key: Option<&str>,
        values: Vec<String>,
    ) -> anyhow::Result<Vec<Option<Rewrapped>>> {
        Ok(crate::rekey::rewrap(
            &vault_keys(org_id),
            entry_key,
            &values,
        )?)
    }

    fn rewrap_file(
        &mut self,
        org_id: Option<&str>,
        entry_key: Option<&str>,
        file_key: Option<&str>,
        data: &[u8],
    ) -> anyhow::Result<Option<RewrappedFile>> {
        Ok(crate::rekey::rewrap_file(
            &vault_keys(org_id),
            entry_key,
            file_key,
            data,
        )?)
    }
}

/// Personal and organization entries, not yet migrated and broken by v1.16.0,
/// with several attachments, keyed and keyless.
fn mixed_vault() -> Server {
    let mut server = Server::default();
    for (id, org_id, broken) in [
        ("personal", None, false),
        ("organization", Some(ORG), false),
        ("broken", None, true),
        ("broken-org", Some(ORG), true),
    ] {
        server.entry(id, org_id);
        server.attach(id, &format!("{id}-a"), true);
        server.attach(id, &format!("{id}-b"), true);
        server.attach(id, &format!("{id}-old"), false);
        if broken {
            server.migrate_like_1_16_0(id);
        }
    }
    server.entry("plain", None);
    server
}

fn assert_entry_keyed(server: &Server, id: &str) {
    let cipher = &server.ciphers[id];
    assert!(cipher["key"].is_string(), "{id} has no key");
    let target = target(cipher);
    let login = &cipher["login"];
    for (value, plaintext) in [
        (&cipher["name"], id),
        (&cipher["notes"], "notes"),
        (&cipher["somethingNew"]["nested"][0], "unmodelled"),
        (&login["password"], "hunter2"),
        (&login["uris"][0]["uri"], "u"),
        (
            &login["uris"][0]["uriChecksum"],
            uri_checksum(b"u").as_str(),
        ),
        (
            &login["uris"][1]["uriChecksum"],
            uri_checksum(b"v").as_str(),
        ),
        (&login["fido2Credentials"][0]["credentialId"], "cred"),
        (&login["fido2Credentials"][0]["keyValue"], "private"),
        (&cipher["passwordHistory"][0]["password"], "old"),
    ] {
        let value = value.as_str().unwrap();
        assert_eq!(dec(&target, value).unwrap(), plaintext.as_bytes());
    }
    assert_eq!(login["autofillOnPageLoad"], true);
    assert_eq!(login["passwordRevisionDate"], "2025-01-01T00:00:00.000000Z");
    assert_eq!(cipher["somethingNew"]["nested"][1], 7);
}

#[test]
fn test_migrate_entry_with_attachment() {
    let mut server = Server::default();
    server.entry("e", None);
    server.attach("e", "file", true);

    assert_eq!(server.migrate().migrated, 1);

    assert_entry_keyed(&server, "e");
    server.assert_all_open();
    // the file itself was not uploaded again
    assert!(!server.writes.contains(&"upload"));
}

#[test]
fn test_repairs_entry_broken_by_1_16_0() {
    let mut server = Server::default();
    server.entry("e", None);
    server.attach("e", "file", true);
    server.migrate_like_1_16_0("e");
    assert_eq!(server.client_files(), [None]);
    let key = server.ciphers["e"]["key"].clone();

    let summary = server.migrate();

    assert_eq!((summary.migrated, summary.repaired), (0, 1));
    assert_eq!(server.ciphers["e"]["key"], key);
    server.assert_all_open();
    assert_entry_keyed(&server, "e");
    // one request for the attachment, one for the URI checksums
    assert_eq!(server.writes, ["put", "put"]);
}

#[test]
fn test_mixed_vault_then_second_run_changes_nothing() {
    let mut server = mixed_vault();

    let summary = server.migrate();

    assert_eq!(
        summary,
        Summary {
            migrated: 3,
            repaired: 2,
            failed: 0
        }
    );
    for id in ["personal", "organization", "broken", "broken-org"] {
        assert_entry_keyed(&server, id);
    }
    server.assert_all_open();

    server.writes.clear();
    let before = server.ciphers.clone();
    assert_eq!(server.migrate(), Summary::default());
    assert_eq!(server.writes.len(), 0);
    assert_eq!(server.ciphers, before);
}

#[test]
fn test_interruption_after_every_write_is_recovered() {
    let mut complete = mixed_vault();
    complete.migrate();
    let writes = complete.writes.len();
    for kind in ["put", "upload", "delete"] {
        assert!(complete.writes.contains(&kind));
    }

    for die_after in 1..=writes {
        let mut server = mixed_vault();
        server.die_after = Some(die_after);
        let _ = server.run(false);

        server.die_after = None;
        assert_eq!(server.migrate().failed, 0, "after {die_after} writes");
        server.assert_all_open();
        for id in server.ciphers.keys() {
            assert_entry_keyed(&server, id);
        }
    }
}

#[test]
fn test_unopenable_attachment_leaves_entry_untouched() {
    let mut server = Server::default();
    server.entry("e", None);
    server.attach("e", "good-old", false);
    let (foreign, wrapped) = generate_item_key(&keys(0x99)).unwrap();
    let data = encrypt_file(b"x", &foreign).unwrap();
    let name = enc(&vault_keys(None), b"bad");
    server.push_attachment("e", &name, Some(&wrapped), data);
    server.entry("other", None);
    let before = server.ciphers["e"].clone();

    let summary = server.migrate();

    assert_eq!((summary.migrated, summary.failed), (1, 1));
    assert_eq!(server.ciphers["e"], before);
}

#[test]
fn test_server_ignoring_attachments2_is_detected() {
    for broken in [false, true] {
        let mut server = Server::default();
        server.entry("e", None);
        server.attach("e", "file", true);
        server.attach("e", "old", false);
        if broken {
            server.migrate_like_1_16_0("e");
        }
        server.ignore_attachments2 = true;
        let key = server.ciphers["e"]["key"].clone();

        let summary = server.migrate();

        assert_eq!(summary.failed, 1);
        assert_eq!(server.ciphers["e"]["key"], key);
        assert!(!server.writes.contains(&"delete"));
        assert_eq!(server.writes.last(), Some(&"put"));

        // running again does not pile up copies
        let count = server.attachments_of("e").len();
        assert_eq!(server.migrate().failed, 1);
        assert_eq!(server.attachments_of("e").len(), count);
    }
}

#[test]
fn test_dry_run_reports_without_writing() {
    let mut server = mixed_vault();

    let (summary, out) = server.run(true);

    assert_eq!(summary.unwrap().migrated, 3);
    assert_eq!(server.writes.len(), 0);
    assert!(out.contains(
        "personal\tpersonal\tadd a per-item key, re-encrypt and upload \
         again 1 attachment(s), add 1 URI checksum(s)"
    ));
    assert!(out.contains(
        "plain\tplain\tadd a per-item key, add 1 URI checksum(s)\n"
    ));
    assert!(out.contains(
        "broken\tbroken\tre-encrypt and upload again 1 attachment(s), \
         repair 2 attachment(s), add 2 URI checksum(s)"
    ));
    assert!(out.ends_with("would migrate 3 entries and repair 2\n"));
}

#[test]
fn test_repairs_uri_checksums_without_attachments() {
    let mut server = Server::default();
    server.entry("e", None);
    server.migrate_like_1_16_0("e");

    let (summary, out) = server.run(true);
    assert_eq!(summary.unwrap().repaired, 1);
    assert!(out.contains("e\te\tadd 2 URI checksum(s)\n"));
    assert_eq!(server.writes.len(), 0);

    assert_eq!(server.migrate().repaired, 1);
    assert_entry_keyed(&server, "e");
    server.writes.clear();
    assert_eq!(server.migrate(), Summary::default());
    assert_eq!(server.writes.len(), 0);
}

#[test]
fn test_wrong_uri_checksum_is_reported_and_left_alone() {
    let mut server = Server::default();
    for id in ["keyed", "unkeyed"] {
        server.entry(id, None);
    }
    server.migrate_like_1_16_0("keyed");
    for id in ["keyed", "unkeyed"] {
        let key = target(&server.ciphers[id]);
        server.ciphers.get_mut(id).unwrap()["login"]["uris"][0]
            ["uriChecksum"] = enc(&key, b"wrong").into();
    }
    let unkeyed = server.ciphers["unkeyed"].clone();
    let wrong =
        server.ciphers["keyed"]["login"]["uris"][0]["uriChecksum"].clone();

    let (summary, out) = server.run(true);
    assert_eq!(summary.unwrap().failed, 1);
    assert!(out.contains(
        "keyed\tkeyed\t1 URI checksum(s) do not match, left unchanged"
    ));

    let summary = server.migrate();

    // adding a key to the unkeyed one would hide its URI
    assert_eq!((summary.repaired, summary.failed), (1, 1));
    assert_eq!(server.ciphers["unkeyed"], unkeyed);
    let uris = &server.ciphers["keyed"]["login"]["uris"];
    assert_eq!(uris[0]["uriChecksum"], wrong);
    assert!(uris[1]["uriChecksum"].is_string());
}
