use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};

const PROTOCOL_REVISION: u32 = 3;

pub const VERSION: u32 = {
    const fn unwrap(res: &Result<u32, std::num::ParseIntError>) -> u32 {
        match res {
            Ok(t) => *t,
            Err(_) => panic!("failed to parse cargo version"),
        }
    }

    let major = env!("CARGO_PKG_VERSION_MAJOR");
    let minor = env!("CARGO_PKG_VERSION_MINOR");
    let patch = env!("CARGO_PKG_VERSION_PATCH");

    unwrap(&u32::from_str_radix(major, 10)) * 1_000_000
        + unwrap(&u32::from_str_radix(minor, 10)) * 1_000_000
        + unwrap(&u32::from_str_radix(patch, 10)) * 1_000_000
        + PROTOCOL_REVISION
};

#[derive(serde::Serialize, serde::Deserialize, Debug)]
pub struct Request {
    tty: Option<String>,
    environment: Option<Environment>,
    action: Action,
}

impl Request {
    pub fn new(environment: Environment, action: Action) -> Self {
        Self {
            tty: None,
            environment: Some(environment),
            action,
        }
    }

    pub fn into_parts(self) -> (Action, Environment) {
        (
            self.action,
            self.environment.unwrap_or_else(|| Environment {
                tty: self.tty.map(|tty| SerializableOsString(tty.into())),
                env_vars: vec![],
            }),
        )
    }
}

// Taken from https://github.com/gpg/gnupg/blob/36dbca3e6944d13e75e96eace634e58a7d7e201d/common/session-env.c#L62-L91
pub const ENVIRONMENT_VARIABLES: &[&str] = &[
    // Used to set ttytype
    "TERM",
    // The X display
    "DISPLAY",
    // Xlib Authentication
    "XAUTHORITY",
    // Used by Xlib to select X input modules (e.g. "@im=SCIM")
    "XMODIFIERS",
    // For the Wayland display engine.
    "WAYLAND_DISPLAY",
    // Used by Qt and other non-GTK toolkits to check for X11 or Wayland
    "XDG_SESSION_TYPE",
    // Used by Qt to explicitly request X11 or Wayland; in particular, needed to
    // make Qt use Wayland on GNOME
    "QT_QPA_PLATFORM",
    // Used by GTK to select GTK input modules (e.g. "scim-bridge")
    "GTK_IM_MODULE",
    // Used by GNOME 3 to talk to gcr over dbus
    "DBUS_SESSION_BUS_ADDRESS",
    // Used by Qt to select Qt input modules (e.g. "xim")
    "QT_IM_MODULE",
    // Used for communication with non-standard Pinentries
    "PINENTRY_USER_DATA",
    // Used to pass window information
    "PINENTRY_GEOM_HINT",
];

pub static ENVIRONMENT_VARIABLES_OS: std::sync::LazyLock<
    Vec<std::ffi::OsString>,
> = std::sync::LazyLock::new(|| {
    ENVIRONMENT_VARIABLES
        .iter()
        .map(std::ffi::OsString::from)
        .collect()
});

#[derive(Hash, PartialEq, Eq, Debug, Clone)]
struct SerializableOsString(std::ffi::OsString);

impl serde::Serialize for SerializableOsString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        serializer.serialize_str(&crate::base64::encode(self.0.as_bytes()))
    }
}

impl<'de> serde::Deserialize<'de> for SerializableOsString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct Visitor;

        impl serde::de::Visitor<'_> for Visitor {
            type Value = SerializableOsString;

            fn expecting(
                &self,
                formatter: &mut std::fmt::Formatter,
            ) -> std::fmt::Result {
                formatter.write_str("base64 encoded os string")
            }

            fn visit_str<E>(self, s: &str) -> Result<Self::Value, E>
            where
                E: serde::de::Error,
            {
                Ok(SerializableOsString(std::ffi::OsString::from_vec(
                    crate::base64::decode(s).map_err(|_| {
                        E::invalid_value(serde::de::Unexpected::Str(s), &self)
                    })?,
                )))
            }
        }

        deserializer.deserialize_str(Visitor)
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone)]
pub struct Environment {
    tty: Option<SerializableOsString>,
    env_vars: Vec<(SerializableOsString, SerializableOsString)>,
}

impl Environment {
    pub fn new(
        tty: Option<std::ffi::OsString>,
        env_vars: Vec<(std::ffi::OsString, std::ffi::OsString)>,
    ) -> Self {
        Self {
            tty: tty.map(SerializableOsString),
            env_vars: env_vars
                .into_iter()
                .map(|(k, v)| {
                    (SerializableOsString(k), SerializableOsString(v))
                })
                .collect(),
        }
    }

    pub fn tty(&self) -> Option<&std::ffi::OsStr> {
        self.tty.as_ref().map(|tty| tty.0.as_os_str())
    }

    pub fn env_vars(
        &self,
    ) -> std::collections::HashMap<std::ffi::OsString, std::ffi::OsString>
    {
        self.env_vars
            .iter()
            .map(|(var, val)| (var.0.clone(), val.0.clone()))
            .filter(|(var, _)| (*ENVIRONMENT_VARIABLES_OS).contains(var))
            .collect()
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "type")]
pub enum Action {
    Login,
    Register,
    Unlock,
    CheckLock,
    Lock,
    Sync,
    Decrypt {
        cipherstring: String,
        entry_key: Option<String>,
        org_id: Option<String>,
    },
    Encrypt {
        plaintext: String,
        entry_key: Option<String>,
        org_id: Option<String>,
    },
    GenerateKey {
        org_id: Option<String>,
    },
    RekeyCipher {
        org_id: Option<String>,
        cipher: String,
    },
    AddUriChecksums {
        org_id: Option<String>,
        cipher: String,
    },
    Rewrap {
        org_id: Option<String>,
        entry_key: Option<String>,
        values: Vec<String>,
    },
    RewrapFile {
        org_id: Option<String>,
        entry_key: Option<String>,
        file_key: Option<String>,
        data: String,
    },
    /// Require a master password reprompt if the synced entry with this id
    /// has `reprompt = 1`; a no-op otherwise.
    Reprompt {
        entry_id: String,
    },
    ClipboardStore {
        text: String,
    },
    Quit,
    Version,
}

impl std::fmt::Debug for Action {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Login => f.write_str("Login"),
            Self::Register => f.write_str("Register"),
            Self::Unlock => f.write_str("Unlock"),
            Self::CheckLock => f.write_str("CheckLock"),
            Self::Lock => f.write_str("Lock"),
            Self::Sync => f.write_str("Sync"),
            Self::Decrypt {
                cipherstring,
                entry_key,
                org_id,
            } => f
                .debug_struct("Decrypt")
                .field("cipherstring", cipherstring)
                .field("entry_key", entry_key)
                .field("org_id", org_id)
                .finish(),
            Self::Encrypt {
                plaintext: _,
                entry_key,
                org_id,
            } => f
                .debug_struct("Encrypt")
                .field("plaintext", &"[REDACTED]")
                .field("entry_key", entry_key)
                .field("org_id", org_id)
                .finish(),
            Self::GenerateKey { org_id } => f
                .debug_struct("GenerateKey")
                .field("org_id", org_id)
                .finish(),
            Self::RekeyCipher { org_id, .. } => f
                .debug_struct("RekeyCipher")
                .field("org_id", org_id)
                .finish_non_exhaustive(),
            Self::AddUriChecksums { org_id, .. } => f
                .debug_struct("AddUriChecksums")
                .field("org_id", org_id)
                .finish_non_exhaustive(),
            Self::Rewrap { org_id, .. } => f
                .debug_struct("Rewrap")
                .field("org_id", org_id)
                .finish_non_exhaustive(),
            Self::RewrapFile { org_id, .. } => f
                .debug_struct("RewrapFile")
                .field("org_id", org_id)
                .finish_non_exhaustive(),
            Self::Reprompt { entry_id } => f
                .debug_struct("Reprompt")
                .field("entry_id", entry_id)
                .finish(),
            Self::ClipboardStore { text: _ } => f
                .debug_struct("ClipboardStore")
                .field("text", &"[REDACTED]")
                .finish(),
            Self::Quit => f.write_str("Quit"),
            Self::Version => f.write_str("Version"),
        }
    }
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(tag = "type")]
pub enum Response {
    Ack,
    Error {
        error: String,
    },
    Decrypt {
        plaintext: String,
    },
    Encrypt {
        cipherstring: String,
    },
    GenerateKey {
        key: String,
    },
    RekeyCipher {
        cipher: String,
    },
    AddUriChecksums {
        cipher: String,
        checksums: crate::rekey::UriChecksums,
    },
    Rewrap {
        values: Vec<Option<crate::rekey::Rewrapped>>,
    },
    RewrapFile {
        file: Option<crate::rekey::RewrappedFile>,
    },
    Version {
        version: u32,
    },
}

impl std::fmt::Debug for Response {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Ack => f.write_str("Ack"),
            Self::Error { error } => {
                f.debug_struct("Error").field("error", error).finish()
            }
            Self::Decrypt { plaintext: _ } => f
                .debug_struct("Decrypt")
                .field("plaintext", &"[REDACTED]")
                .finish(),
            Self::Encrypt { cipherstring } => f
                .debug_struct("Encrypt")
                .field("cipherstring", cipherstring)
                .finish(),
            Self::GenerateKey { key } => {
                f.debug_struct("GenerateKey").field("key", key).finish()
            }
            Self::RekeyCipher { .. } => {
                f.debug_struct("RekeyCipher").finish_non_exhaustive()
            }
            Self::AddUriChecksums { checksums, .. } => f
                .debug_struct("AddUriChecksums")
                .field("checksums", checksums)
                .finish_non_exhaustive(),
            Self::Rewrap { .. } => {
                f.debug_struct("Rewrap").finish_non_exhaustive()
            }
            Self::RewrapFile { file } => {
                f.debug_struct("RewrapFile").field("file", file).finish()
            }
            Self::Version { version } => {
                f.debug_struct("Version").field("version", version).finish()
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_protocol_debug_redacts_plaintext() {
        let enc = Action::Encrypt {
            plaintext: "super-secret-value".to_string(),
            entry_key: None,
            org_id: None,
        };
        let enc_dbg = format!("{enc:?}");
        assert!(!enc_dbg.contains("super-secret-value"));
        assert!(enc_dbg.contains("[REDACTED]"));

        let clip = Action::ClipboardStore {
            text: "clipboard-secret".to_string(),
        };
        let clip_dbg = format!("{clip:?}");
        assert!(!clip_dbg.contains("clipboard-secret"));
        assert!(clip_dbg.contains("[REDACTED]"));

        let dec = Response::Decrypt {
            plaintext: "decrypted-secret".to_string(),
        };
        let dec_dbg = format!("{dec:?}");
        assert!(!dec_dbg.contains("decrypted-secret"));
        assert!(dec_dbg.contains("[REDACTED]"));
    }

    #[test]
    fn test_reprompt_action_round_trips() {
        let json = serde_json::to_string(&Action::Reprompt {
            entry_id: "abc".to_string(),
        })
        .unwrap();
        assert_eq!(json, r#"{"type":"Reprompt","entry_id":"abc"}"#);
        let action: Action = serde_json::from_str(&json).unwrap();
        assert!(matches!(
            action,
            Action::Reprompt { entry_id } if entry_id == "abc"
        ));
    }

    #[test]
    fn test_protocol_version_includes_revision() {
        const { assert!(VERSION % 1_000_000 >= PROTOCOL_REVISION) };
    }
}
