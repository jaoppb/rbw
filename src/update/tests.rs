//! Updates against an in-memory server, with real cryptography. The fixtures
//! are compared field by field, including ones rbw does not model.

use super::*;

use crate::cipherstring::CipherString;
use crate::locked::Keys;
use crate::rekey::{generate_item_key, uri_checksum, UriChecksums};

const NOW: &str = "2026-01-02T03:04:05Z";
const REVISION: &str = "2025-01-01T00:00:00.000000Z";

fn keys(org_id: Option<&str>) -> Keys {
    let mut vec = crate::locked::Vec::new();
    let seed = if org_id.is_some() { 0x22 } else { 0x11 };
    vec.extend(std::iter::repeat_n(seed, 64));
    Keys::new(vec)
}

/// A login with everything, under the vault key or its own.
fn login(org_id: Option<&str>, own_key: bool) -> Value {
    let vault = keys(org_id);
    let (item, wrapped) = generate_item_key(&vault).unwrap();
    let key = if own_key { &item } else { &vault };
    let e = |s: &str| {
        CipherString::encrypt_symmetric(key, s.as_bytes())
            .unwrap()
            .to_string()
    };
    let uri = |u: &str| {
        serde_json::json!({
            "uri": e(u),
            "match": 1,
            "uriChecksum": e(&uri_checksum(u.as_bytes())),
        })
    };
    serde_json::json!({
        "id": "id",
        "type": 1,
        "organizationId": org_id,
        "collectionIds": ["c1"],
        "folderId": "f1",
        "favorite": true,
        "reprompt": 1,
        "key": own_key.then_some(wrapped),
        "name": e("name"),
        "notes": e("notes"),
        "revisionDate": REVISION,
        "somethingNew": { "nested": [e("unmodelled"), 7] },
        "attachments": [{ "id": "a1", "fileName": e("file"), "key": "k" }],
        "fields": [
            { "type": 1, "name": e("pin"), "value": e("1234"),
              "linkedId": null },
            { "type": 3, "name": e("linked"), "value": null,
              "linkedId": 100 },
        ],
        "passwordHistory": [{ "lastUsedDate": REVISION, "password": e("old") }],
        "login": {
            "username": e("user"),
            "password": e("hunter2"),
            "totp": e("totp"),
            "passwordRevisionDate": REVISION,
            "autofillOnPageLoad": true,
            "futureLoginField": e("keep me"),
            "fido2Credentials": [{ "credentialId": e("cred"),
                                   "keyValue": e("private") }],
            "uris": [uri("https://a.invalid"), uri("https://b.invalid/x?y")],
        },
    })
}

struct Server {
    cipher: Value,
    puts: Vec<Value>,
}

impl Server {
    fn new(cipher: Value) -> Self {
        Self {
            cipher,
            puts: vec![],
        }
    }

    /// What is stored after a save, without the request-only field.
    fn saved(&self) -> Value {
        let mut body = self.puts.last().unwrap().clone();
        assert_eq!(body["lastKnownRevisionDate"], REVISION);
        body.as_object_mut()
            .unwrap()
            .remove("lastKnownRevisionDate");
        body
    }
}

impl Backend for Server {
    fn get(&mut self, _id: &str) -> anyhow::Result<Value> {
        Ok(self.cipher.clone())
    }

    fn put(&mut self, _id: &str, body: &Value) -> anyhow::Result<()> {
        self.puts.push(body.clone());
        Ok(())
    }

    fn add_uri_checksums(
        &mut self,
        cipher: &Value,
    ) -> anyhow::Result<(Value, UriChecksums)> {
        let mut cipher = cipher.clone();
        let org_id = cipher["organizationId"].as_str().map(str::to_string);
        let res = crate::rekey::add_uri_checksums(
            &mut cipher,
            &keys(org_id.as_deref()),
        )?;
        Ok((cipher, res))
    }

    fn list(&mut self) -> anyhow::Result<Vec<Value>> {
        unimplemented!()
    }
    fn download(&mut self, _: &str, _: &str) -> anyhow::Result<Vec<u8>> {
        unimplemented!()
    }
    fn upload(
        &mut self,
        _: &str,
        _: &str,
        _: &str,
        _: &[u8],
    ) -> anyhow::Result<()> {
        unimplemented!()
    }
    fn delete(&mut self, _: &str, _: &str) -> anyhow::Result<()> {
        unimplemented!()
    }
    fn label(&mut self, _: &Value) -> String {
        unimplemented!()
    }
    fn rekey(&mut self, _: &Value) -> anyhow::Result<Value> {
        unimplemented!()
    }
    fn rewrap(
        &mut self,
        _: Option<&str>,
        _: Option<&str>,
        _: Vec<String>,
    ) -> anyhow::Result<Vec<Option<crate::rekey::Rewrapped>>> {
        unimplemented!()
    }
    fn rewrap_file(
        &mut self,
        _: Option<&str>,
        _: Option<&str>,
        _: Option<&str>,
        _: &[u8],
    ) -> anyhow::Result<Option<crate::rekey::RewrappedFile>> {
        unimplemented!()
    }
}

/// The body that stores `cipher` again unchanged.
fn unchanged(cipher: &Value) -> Value {
    let mut body = crate::migrate::put_body(cipher).unwrap();
    body.as_object_mut()
        .unwrap()
        .remove("lastKnownRevisionDate");
    body
}

fn saved_after(cipher: &Value, changes: &Changes) -> Value {
    let mut server = Server::new(cipher.clone());
    save(&mut server, "id", Some(REVISION), changes, NOW).unwrap();
    server.saved()
}

fn variants() -> impl Iterator<Item = Value> {
    [None, Some("org")]
        .into_iter()
        .flat_map(|org| [login(org, false), login(org, true)])
}

#[test]
fn test_password_change_keeps_everything_else() {
    for cipher in variants() {
        let changes = Changes {
            password: Some(Some("new".to_string())),
            ..Changes::default()
        };
        let mut expected = unchanged(&cipher);
        expected["login"]["password"] = "new".into();
        expected["login"]["passwordRevisionDate"] = NOW.into();
        expected["passwordHistory"] = serde_json::json!([
            { "lastUsedDate": NOW, "password": cipher["login"]["password"] },
            cipher["passwordHistory"][0],
        ]);
        assert_eq!(saved_after(&cipher, &changes), expected);
    }
}

#[test]
fn test_notes_change_adds_no_history() {
    for cipher in variants() {
        for notes in [Some("new".to_string()), None] {
            let mut expected = unchanged(&cipher);
            expected["notes"] = notes.clone().into();
            let changes = Changes {
                notes: Some(notes),
                ..Changes::default()
            };
            assert_eq!(saved_after(&cipher, &changes), expected);
        }
    }
}

#[test]
fn test_first_password_starts_no_history() {
    let mut cipher = login(None, true);
    cipher["login"]["password"] = Value::Null;
    cipher["passwordHistory"] = Value::Null;
    let changes = Changes {
        password: Some(Some("new".to_string())),
        ..Changes::default()
    };
    let saved = saved_after(&cipher, &changes);
    assert_eq!(saved["login"]["passwordRevisionDate"], NOW);
    assert_eq!(saved["passwordHistory"], Value::Null);
}

#[test]
fn test_missing_uri_checksum_is_filled_and_wrong_one_is_left() {
    for own_key in [false, true] {
        let mut cipher = login(None, own_key);
        cipher["login"]["uris"][0]
            .as_object_mut()
            .unwrap()
            .remove("uriChecksum");
        let wrong = cipher["login"]["uris"][1]["uri"].clone();
        cipher["login"]["uris"][1]["uriChecksum"] = wrong.clone();

        let saved = saved_after(
            &cipher,
            &Changes {
                notes: Some(None),
                ..Changes::default()
            },
        );
        assert!(saved["login"]["uris"][0]["uriChecksum"].is_string());
        assert_eq!(saved["login"]["uris"][1]["uriChecksum"], wrong);
        let mut server = Server::new(saved);
        let (_, left) =
            server.add_uri_checksums(&server.cipher.clone()).unwrap();
        assert_eq!((left.added, left.wrong), (0, 1));
    }
}

#[test]
fn test_entry_changed_elsewhere_is_not_overwritten() {
    let mut cipher = login(None, true);
    cipher["revisionDate"] = "2025-06-01T00:00:00.000000Z".into();
    let mut server = Server::new(cipher);
    let changes = Changes {
        notes: Some(None),
        ..Changes::default()
    };

    for revision in [Some(REVISION), None] {
        let err =
            save(&mut server, "id", revision, &changes, NOW).unwrap_err();
        assert!(err.to_string().contains("nothing was saved"));
    }
    assert_eq!(server.puts, Vec::<Value>::new());
}

#[test]
fn test_ssh_rotation_keeps_everything_else() {
    let mut cipher = login(Some("org"), true);
    cipher["type"] = 5.into();
    cipher["login"] = Value::Null;
    cipher["sshKey"] = serde_json::json!({
        "privateKey": "p", "publicKey": "q", "keyFingerprint": "f",
        "futureSshField": "keep me",
    });
    let field = |value: &str| crate::db::Field {
        ty: Some(crate::api::FieldType::Text),
        name: Some("rotated_at".to_string()),
        value: Some(value.to_string()),
        linked_id: None,
    };
    let changes = Changes {
        notes: Some(Some("rotated".to_string())),
        ssh_key: Some(SshKey {
            private_key: "p2".to_string(),
            public_key: "q2".to_string(),
            fingerprint: "f2".to_string(),
        }),
        fields: vec![(1, field("replaced")), (2, field("added"))],
        ..Changes::default()
    };

    let mut expected = unchanged(&cipher);
    expected["notes"] = "rotated".into();
    expected["sshKey"]["privateKey"] = "p2".into();
    expected["sshKey"]["publicKey"] = "q2".into();
    expected["sshKey"]["keyFingerprint"] = "f2".into();
    expected["fields"][1]["value"] = "replaced".into();
    expected["fields"].as_array_mut().unwrap().push(serde_json::json!({
        "type": 0, "name": "rotated_at", "value": "added", "linkedId": null,
    }));
    assert_eq!(saved_after(&cipher, &changes), expected);
}
