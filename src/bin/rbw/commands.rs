use std::{fmt::Write as _, io::Write as _, os::unix::ffi::OsStrExt as _};

use anyhow::Context as _;

// The default number of seconds the generated TOTP
// code lasts for before a new one must be generated
const TOTP_DEFAULT_STEP: u64 = 30;

const MISSING_CONFIG_HELP: &str =
    "Before using rbw, you must configure the email address you would like to \
    use to log in to the server by running:\n\n    \
        rbw config set email <email>\n\n\
    Additionally, if you are using a self-hosted installation, you should \
    run:\n\n    \
        rbw config set base_url <url>\n\n\
    and, if your server has a non-default identity url:\n\n    \
        rbw config set identity_url <url>\n";

#[derive(Debug, Clone)]
pub enum Needle {
    Name(String),
    Uri(url::Url),
    Uuid(uuid::Uuid, String),
}

impl std::fmt::Display for Needle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let value = match &self {
            Self::Name(name) => name.clone(),
            Self::Uri(uri) => uri.to_string(),
            Self::Uuid(_, s) => s.clone(),
        };
        write!(f, "{value}")
    }
}

#[allow(clippy::unnecessary_wraps)]
pub fn parse_needle(arg: &str) -> Result<Needle, std::convert::Infallible> {
    if let Ok(uuid) = uuid::Uuid::parse_str(arg) {
        return Ok(Needle::Uuid(uuid, arg.to_string()));
    }
    if let Ok(url) = url::Url::parse(arg) {
        if url.is_special() {
            return Ok(Needle::Uri(url));
        }
    }

    Ok(Needle::Name(arg.to_string()))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Field {
    Notes,
    Username,
    Password,
    Totp,
    Uris,
    IdentityName,
    City,
    State,
    PostalCode,
    Country,
    Phone,
    Ssn,
    License,
    Passport,
    CardNumber,
    Expiration,
    ExpMonth,
    ExpYear,
    Cvv,
    Cardholder,
    Brand,
    Name,
    Email,
    Address,
    Address1,
    Address2,
    Address3,
    Fingerprint,
    PublicKey,
    PrivateKey,
    Title,
    FirstName,
    MiddleName,
    LastName,
}

impl std::str::FromStr for Field {
    type Err = anyhow::Error;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        Ok(match s.to_lowercase().as_str() {
            "notes" | "note" => Self::Notes,
            "username" | "user" => Self::Username,
            "password" => Self::Password,
            "totp" | "code" => Self::Totp,
            "uris" | "urls" | "sites" => Self::Uris,
            "identityname" => Self::IdentityName,
            "city" => Self::City,
            "state" => Self::State,
            "postcode" | "zipcode" | "zip" => Self::PostalCode,
            "country" => Self::Country,
            "phone" => Self::Phone,
            "ssn" => Self::Ssn,
            "license" => Self::License,
            "passport" => Self::Passport,
            "number" | "card" => Self::CardNumber,
            "exp" => Self::Expiration,
            "exp_month" | "month" => Self::ExpMonth,
            "exp_year" | "year" => Self::ExpYear,
            // the word "code" got preceeded by Totp
            "cvv" => Self::Cvv,
            "cardholder" | "cardholder_name" => Self::Cardholder,
            "brand" | "type" => Self::Brand,
            "name" => Self::Name,
            "email" => Self::Email,
            "address1" => Self::Address1,
            "address2" => Self::Address2,
            "address3" => Self::Address3,
            "address" => Self::Address,
            "fingerprint" => Self::Fingerprint,
            "public_key" => Self::PublicKey,
            "private_key" => Self::PrivateKey,
            "title" => Self::Title,
            "first_name" => Self::FirstName,
            "middle_name" => Self::MiddleName,
            "last_name" => Self::LastName,
            _ => anyhow::bail!("unknown field {s}"),
        })
    }
}

impl Field {
    fn as_str(&self) -> &str {
        match self {
            Self::Notes => "notes",
            Self::Username => "username",
            Self::Password => "password",
            Self::Totp => "totp",
            Self::Uris => "uris",
            Self::IdentityName => "identityname",
            Self::City => "city",
            Self::State => "state",
            Self::PostalCode => "postcode",
            Self::Country => "country",
            Self::Phone => "phone",
            Self::Ssn => "ssn",
            Self::License => "license",
            Self::Passport => "passport",
            Self::CardNumber => "number",
            Self::Expiration => "exp",
            Self::ExpMonth => "exp_month",
            Self::ExpYear => "exp_year",
            Self::Cvv => "cvv",
            Self::Cardholder => "cardholder",
            Self::Brand => "brand",
            Self::Name => "name",
            Self::Email => "email",
            Self::Address1 => "address1",
            Self::Address2 => "address2",
            Self::Address3 => "address3",
            Self::Address => "address",
            Self::Fingerprint => "fingerprint",
            Self::PublicKey => "public_key",
            Self::PrivateKey => "private_key",
            Self::Title => "title",
            Self::FirstName => "first_name",
            Self::MiddleName => "middle_name",
            Self::LastName => "last_name",
        }
    }
}

impl std::fmt::Display for Field {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

#[derive(Debug, serde::Serialize)]
struct DecryptedListCipher {
    id: String,
    name: Option<String>,
    user: Option<String>,
    folder: Option<String>,
    uris: Option<Vec<String>>,
    #[serde(rename = "type")]
    entry_type: Option<String>,
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedSearchCipher {
    id: String,
    #[serde(rename = "type")]
    entry_type: String,
    folder: Option<String>,
    name: String,
    user: Option<String>,
    uris: Vec<(String, Option<rbw::api::UriMatchType>)>,
    fields: Vec<String>,
    notes: Option<String>,
}

impl DecryptedSearchCipher {
    fn display_name(&self) -> String {
        self.user.as_ref().map_or_else(
            || self.name.clone(),
            |user| format!("{user}@{}", self.name),
        )
    }

    #[allow(clippy::struct_excessive_bools)]
    fn matches(
        &self,
        needle: &Needle,
        username: Option<&str>,
        folder: Option<&str>,
        flags: MatchFlags,
    ) -> bool {
        let match_str = match (flags.ignore_case, flags.exact) {
            (true, true) => |field: &str, search_term: &str| {
                field.to_lowercase() == search_term.to_lowercase()
            },
            (true, false) => |field: &str, search_term: &str| {
                field.to_lowercase().contains(&search_term.to_lowercase())
            },
            (false, true) => {
                |field: &str, search_term: &str| field == search_term
            }
            (false, false) => {
                |field: &str, search_term: &str| field.contains(search_term)
            }
        };

        match (self.folder.as_deref(), folder) {
            (Some(folder), Some(given_folder)) => {
                if !match_str(folder, given_folder) {
                    return false;
                }
            }
            (Some(_), None) => {
                if flags.strict_folder {
                    return false;
                }
            }
            (None, Some(_)) => {
                return false;
            }
            (None, None) => {}
        }

        match (&self.user, username) {
            (Some(username), Some(given_username)) => {
                if !match_str(username, given_username) {
                    return false;
                }
            }
            (Some(_), None) => {
                if flags.strict_username {
                    return false;
                }
            }
            (None, Some(_)) => {
                return false;
            }
            (None, None) => {}
        }

        match needle {
            Needle::Uuid(uuid, s) => {
                if uuid::Uuid::parse_str(&self.id) != Ok(*uuid)
                    && !match_str(&self.name, s)
                {
                    return false;
                }
            }
            Needle::Name(name) => {
                if !match_str(&self.name, name) {
                    return false;
                }
            }
            Needle::Uri(given_uri) => {
                if self.uris.iter().all(|(uri, match_type)| {
                    !matches_url(uri, *match_type, given_uri)
                }) {
                    return false;
                }
            }
        }

        true
    }

    fn search_match(&self, term: &str, folder: Option<&str>) -> bool {
        if let Some(folder) = folder {
            if self.folder.as_deref() != Some(folder) {
                return false;
            }
        }

        let mut fields = vec![self.name.clone()];
        if let Some(notes) = &self.notes {
            fields.push(notes.clone());
        }
        if let Some(user) = &self.user {
            fields.push(user.clone());
        }
        fields.extend(self.uris.iter().map(|(uri, _)| uri).cloned());
        fields.extend(self.fields.iter().cloned());

        for field in fields {
            if field.to_lowercase().contains(&term.to_lowercase()) {
                return true;
            }
        }

        false
    }
}

impl From<DecryptedSearchCipher> for DecryptedListCipher {
    fn from(value: DecryptedSearchCipher) -> Self {
        Self {
            id: value.id,
            entry_type: Some(value.entry_type),
            name: Some(value.name),
            user: value.user,
            folder: value.folder,
            uris: Some(value.uris.into_iter().map(|(s, _)| s).collect()),
        }
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedCipher {
    id: String,
    folder: Option<String>,
    name: String,
    data: DecryptedData,
    fields: Vec<DecryptedField>,
    notes: Option<String>,
    history: Vec<DecryptedHistoryEntry>,
}

impl DecryptedCipher {
    fn display_short(&self, desc: &str, clipboard: bool) -> bool {
        match &self.data {
            DecryptedData::Login { password, .. } => {
                password.as_ref().map_or_else(
                    || {
                        eprintln!("entry for '{desc}' had no password");
                        false
                    },
                    |password| val_display_or_store(clipboard, password),
                )
            }
            DecryptedData::Card { number, .. } => {
                number.as_ref().map_or_else(
                    || {
                        eprintln!("entry for '{desc}' had no card number");
                        false
                    },
                    |number| val_display_or_store(clipboard, number),
                )
            }
            DecryptedData::Identity {
                title,
                first_name,
                middle_name,
                last_name,
                ..
            } => {
                let names: Vec<_> =
                    [title, first_name, middle_name, last_name]
                        .iter()
                        .copied()
                        .flatten()
                        .cloned()
                        .collect();
                if names.is_empty() {
                    eprintln!("entry for '{desc}' had no name");
                    false
                } else {
                    val_display_or_store(clipboard, &names.join(" "))
                }
            }
            DecryptedData::SecureNote => self.notes.as_ref().map_or_else(
                || {
                    eprintln!("entry for '{desc}' had no notes");
                    false
                },
                |notes| val_display_or_store(clipboard, notes),
            ),
            DecryptedData::SshKey { public_key, .. } => {
                public_key.as_ref().map_or_else(
                    || {
                        eprintln!("entry for '{desc}' had no public key");
                        false
                    },
                    |public_key| val_display_or_store(clipboard, public_key),
                )
            }
        }
    }

    fn display_custom_field(&self, field: &str, clipboard: bool) {
        for f in &self.fields {
            if let Some(name) = &f.name {
                if name.to_lowercase().as_str().contains(field) {
                    val_display_or_store(
                        clipboard,
                        f.value.as_deref().unwrap_or(""),
                    );
                    break;
                }
            }
        }
    }

    fn display_field(&self, desc: &str, field: &str, clipboard: bool) {
        let field = field.to_lowercase();
        let field = field.as_str();
        match &self.data {
            DecryptedData::Login {
                username,
                totp,
                uris,
                ..
            } => self.display_login_field(
                desc,
                field,
                clipboard,
                username.as_deref(),
                totp.as_deref(),
                uris.as_deref(),
            ),
            DecryptedData::Card {
                cardholder_name,
                brand,
                exp_month,
                exp_year,
                code,
                ..
            } => self.display_card_field(
                desc,
                field,
                clipboard,
                cardholder_name.as_deref(),
                brand.as_deref(),
                exp_month.as_deref(),
                exp_year.as_deref(),
                code.as_deref(),
            ),
            DecryptedData::Identity { .. } => {
                self.display_identity_field(desc, field, clipboard);
            }
            DecryptedData::SecureNote => match field.parse() {
                Ok(Field::Notes) => {
                    self.display_short(desc, clipboard);
                }
                _ => self.display_custom_field(field, clipboard),
            },
            DecryptedData::SshKey {
                fingerprint,
                private_key,
                ..
            } => match field.parse() {
                Ok(Field::Fingerprint) => {
                    if let Some(fingerprint) = fingerprint {
                        val_display_or_store(clipboard, fingerprint);
                    }
                }
                Ok(Field::PublicKey) => {
                    self.display_short(desc, clipboard);
                }
                Ok(Field::PrivateKey) => {
                    if let Some(private_key) = private_key {
                        val_display_or_store(clipboard, private_key);
                    }
                }
                Ok(Field::Notes) => {
                    if let Some(notes) = &self.notes {
                        val_display_or_store(clipboard, notes);
                    }
                }
                _ => self.display_custom_field(field, clipboard),
            },
        }
    }

    fn display_login_field(
        &self,
        desc: &str,
        field: &str,
        clipboard: bool,
        username: Option<&str>,
        totp: Option<&str>,
        uris: Option<&[DecryptedUri]>,
    ) {
        match field.parse() {
            Ok(Field::Notes) => {
                if let Some(notes) = &self.notes {
                    val_display_or_store(clipboard, notes);
                }
            }
            Ok(Field::Username) => {
                if let Some(username) = username {
                    val_display_or_store(clipboard, username);
                }
            }
            Ok(Field::Totp) => {
                if let Some(totp) = totp {
                    match generate_totp(totp) {
                        Ok(code) => {
                            val_display_or_store(clipboard, &code);
                        }
                        Err(e) => eprintln!("{e}"),
                    }
                }
            }
            Ok(Field::Uris) => {
                if let Some(uris) = uris {
                    let uri_strs: Vec<_> =
                        uris.iter().map(|uri| uri.uri.clone()).collect();
                    val_display_or_store(clipboard, &uri_strs.join("\n"));
                }
            }
            Ok(Field::Password) => {
                self.display_short(desc, clipboard);
            }
            _ => self.display_custom_field(field, clipboard),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn display_card_field(
        &self,
        desc: &str,
        field: &str,
        clipboard: bool,
        cardholder_name: Option<&str>,
        brand: Option<&str>,
        exp_month: Option<&str>,
        exp_year: Option<&str>,
        code: Option<&str>,
    ) {
        match field.parse() {
            Ok(Field::CardNumber) => {
                self.display_short(desc, clipboard);
            }
            Ok(Field::Expiration) => {
                if let (Some(month), Some(year)) = (exp_month, exp_year) {
                    val_display_or_store(
                        clipboard,
                        &format!("{month}/{year}"),
                    );
                }
            }
            Ok(Field::ExpMonth) => {
                if let Some(exp_month) = exp_month {
                    val_display_or_store(clipboard, exp_month);
                }
            }
            Ok(Field::ExpYear) => {
                if let Some(exp_year) = exp_year {
                    val_display_or_store(clipboard, exp_year);
                }
            }
            Ok(Field::Cvv) => {
                if let Some(code) = code {
                    val_display_or_store(clipboard, code);
                }
            }
            Ok(Field::Name | Field::Cardholder) => {
                if let Some(cardholder_name) = cardholder_name {
                    val_display_or_store(clipboard, cardholder_name);
                }
            }
            Ok(Field::Brand) => {
                if let Some(brand) = brand {
                    val_display_or_store(clipboard, brand);
                }
            }
            Ok(Field::Notes) => {
                if let Some(notes) = &self.notes {
                    val_display_or_store(clipboard, notes);
                }
            }
            _ => self.display_custom_field(field, clipboard),
        }
    }

    fn display_identity_field(
        &self,
        desc: &str,
        field: &str,
        clipboard: bool,
    ) {
        let DecryptedData::Identity {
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
            ..
        } = &self.data
        else {
            unreachable!();
        };
        let value = match field.parse() {
            Ok(Field::Name) => {
                self.display_short(desc, clipboard);
                return;
            }
            Ok(Field::Email) => email.as_deref(),
            Ok(Field::Address) => {
                let strs: Vec<_> = [address1, address2, address3]
                    .into_iter()
                    .flatten()
                    .cloned()
                    .collect();
                if !strs.is_empty() {
                    val_display_or_store(clipboard, &strs.join("\n"));
                }
                return;
            }
            Ok(Field::City) => city.as_deref(),
            Ok(Field::State) => state.as_deref(),
            Ok(Field::PostalCode) => postal_code.as_deref(),
            Ok(Field::Country) => country.as_deref(),
            Ok(Field::Phone) => phone.as_deref(),
            Ok(Field::Ssn) => ssn.as_deref(),
            Ok(Field::License) => license_number.as_deref(),
            Ok(Field::Passport) => passport_number.as_deref(),
            Ok(Field::Username) => username.as_deref(),
            Ok(Field::Notes) => self.notes.as_deref(),
            _ => {
                self.display_custom_field(field, clipboard);
                return;
            }
        };
        if let Some(value) = value {
            val_display_or_store(clipboard, value);
        }
    }

    fn display_long(&self, desc: &str, clipboard: bool) {
        match &self.data {
            DecryptedData::Login { .. } => {
                self.display_long_login(desc, clipboard);
            }
            DecryptedData::Card { .. } => {
                self.display_long_card(desc, clipboard);
            }
            DecryptedData::Identity { .. } => {
                self.display_long_identity(desc, clipboard);
            }
            DecryptedData::SecureNote => {
                self.display_short(desc, clipboard);
            }
            DecryptedData::SshKey { fingerprint, .. } => {
                let mut displayed = self.display_short(desc, clipboard);
                displayed |= display_field(
                    "Fingerprint",
                    fingerprint.as_deref(),
                    clipboard,
                );
                displayed |= self.display_custom_fields_long(clipboard);
                self.display_notes_long(displayed);
            }
        }
    }

    fn display_custom_fields_long(&self, clipboard: bool) -> bool {
        let mut displayed = false;
        for field in &self.fields {
            displayed |= display_field(
                field.name.as_deref().unwrap_or("(null)"),
                Some(field.value.as_deref().unwrap_or("")),
                clipboard,
            );
        }
        displayed
    }

    fn display_notes_long(&self, displayed: bool) {
        if let Some(notes) = &self.notes {
            if displayed {
                println!();
            }
            println!("{notes}");
        }
    }

    fn display_long_login(&self, desc: &str, clipboard: bool) {
        let DecryptedData::Login {
            username,
            totp,
            uris,
            ..
        } = &self.data
        else {
            unreachable!();
        };
        let mut displayed = self.display_short(desc, clipboard);
        displayed |=
            display_field("Username", username.as_deref(), clipboard);
        displayed |= display_field("TOTP Secret", totp.as_deref(), clipboard);

        if let Some(uris) = uris {
            for uri in uris {
                displayed |= display_field("URI", Some(&uri.uri), clipboard);
                let match_type = uri.match_type.map(|ty| format!("{ty}"));
                displayed |= display_field(
                    "Match type",
                    match_type.as_deref(),
                    clipboard,
                );
            }
        }

        displayed |= self.display_custom_fields_long(clipboard);
        self.display_notes_long(displayed);
    }

    fn display_long_card(&self, desc: &str, clipboard: bool) {
        let DecryptedData::Card {
            cardholder_name,
            brand,
            exp_month,
            exp_year,
            code,
            ..
        } = &self.data
        else {
            unreachable!();
        };
        let mut displayed = self.display_short(desc, clipboard);
        let exp_displayed = if let (Some(exp_month), Some(exp_year)) =
            (exp_month, exp_year)
        {
            println!("Expiration: {exp_month}/{exp_year}");
            true
        } else {
            false
        };
        displayed |= exp_displayed;
        displayed |= display_field("CVV", code.as_deref(), clipboard);
        displayed |=
            display_field("Name", cardholder_name.as_deref(), clipboard);
        displayed |= display_field("Brand", brand.as_deref(), clipboard);
        self.display_notes_long(displayed);
    }

    fn display_long_identity(&self, desc: &str, clipboard: bool) {
        let DecryptedData::Identity {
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
            ..
        } = &self.data
        else {
            unreachable!();
        };
        let mut displayed = self.display_short(desc, clipboard);
        for (label, value) in [
            ("Address", address1),
            ("Address", address2),
            ("Address", address3),
            ("City", city),
            ("State", state),
            ("Postcode", postal_code),
            ("Country", country),
            ("Phone", phone),
            ("Email", email),
            ("SSN", ssn),
            ("License", license_number),
            ("Passport", passport_number),
            ("Username", username),
        ] {
            displayed |= display_field(label, value.as_deref(), clipboard);
        }
        self.display_notes_long(displayed);
    }

    /// This implementation mirror the `fn display_fied` method on which field to list
    fn display_fields_list(&self) {
        match &self.data {
            DecryptedData::Login {
                username,
                password,
                totp,
                uris,
                ..
            } => {
                if username.is_some() {
                    println!("{}", Field::Username);
                }
                if totp.is_some() {
                    println!("{}", Field::Totp);
                }
                if uris.is_some() {
                    println!("{}", Field::Uris);
                }
                if password.is_some() {
                    println!("{}", Field::Password);
                }
            }
            DecryptedData::Card {
                cardholder_name,
                number,
                brand,
                exp_month,
                exp_year,
                code,
                ..
            } => {
                if number.is_some() {
                    println!("{}", Field::CardNumber);
                }
                if exp_month.is_some() {
                    println!("{}", Field::ExpMonth);
                }
                if exp_year.is_some() {
                    println!("{}", Field::ExpYear);
                }
                if code.is_some() {
                    println!("{}", Field::Cvv);
                }
                if cardholder_name.is_some() {
                    println!("{}", Field::Cardholder);
                }
                if brand.is_some() {
                    println!("{}", Field::Brand);
                }
            }
            DecryptedData::Identity { .. } => {
                self.display_identity_fields_list();
            }
            DecryptedData::SecureNote => (), // handled at the end
            DecryptedData::SshKey {
                fingerprint,
                public_key,
                ..
            } => {
                if fingerprint.is_some() {
                    println!("{}", Field::Fingerprint);
                }
                if public_key.is_some() {
                    println!("{}", Field::PublicKey);
                }
            }
        }

        if self.notes.is_some() {
            println!("{}", Field::Notes);
        }
        for f in &self.fields {
            if let Some(name) = &f.name {
                println!("{name}");
            }
        }
    }

    fn display_identity_fields_list(&self) {
        let DecryptedData::Identity {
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
            title,
            first_name,
            middle_name,
            last_name,
            ..
        } = &self.data
        else {
            unreachable!();
        };
        if [title, first_name, middle_name, last_name]
            .iter()
            .any(|f| f.is_some())
        {
            // the display_field combines all these fields together.
            println!("name");
        }
        if email.is_some() {
            println!("{}", Field::Email);
        }
        if [address1, address2, address3].iter().any(|f| f.is_some()) {
            // the display_field combines all these fields together.
            println!("address");
        }
        for (present, field) in [
            (city.is_some(), Field::City),
            (state.is_some(), Field::State),
            (postal_code.is_some(), Field::PostalCode),
            (country.is_some(), Field::Country),
            (phone.is_some(), Field::Phone),
            (ssn.is_some(), Field::Ssn),
            (license_number.is_some(), Field::License),
            (passport_number.is_some(), Field::Passport),
            (username.is_some(), Field::Username),
        ] {
            if present {
                println!("{field}");
            }
        }
    }

    fn display_json(&self, desc: &str) -> anyhow::Result<()> {
        serde_json::to_writer_pretty(std::io::stdout(), &self)
            .context(format!("failed to write entry '{desc}' to stdout"))?;
        println!();

        Ok(())
    }
}

fn val_display_or_store(clipboard: bool, password: &str) -> bool {
    if clipboard {
        match clipboard_store(password) {
            Ok(()) => true,
            Err(e) => {
                eprintln!("{e}");
                false
            }
        }
    } else {
        println!("{password}");
        true
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[serde(untagged)]
#[cfg_attr(test, derive(Eq, PartialEq))]
enum DecryptedData {
    Login {
        username: Option<String>,
        password: Option<String>,
        totp: Option<String>,
        uris: Option<Vec<DecryptedUri>>,
    },
    Card {
        cardholder_name: Option<String>,
        number: Option<String>,
        brand: Option<String>,
        exp_month: Option<String>,
        exp_year: Option<String>,
        code: Option<String>,
    },
    Identity {
        title: Option<String>,
        first_name: Option<String>,
        middle_name: Option<String>,
        last_name: Option<String>,
        address1: Option<String>,
        address2: Option<String>,
        address3: Option<String>,
        city: Option<String>,
        state: Option<String>,
        postal_code: Option<String>,
        country: Option<String>,
        phone: Option<String>,
        email: Option<String>,
        ssn: Option<String>,
        license_number: Option<String>,
        passport_number: Option<String>,
        username: Option<String>,
    },
    SecureNote,
    SshKey {
        public_key: Option<String>,
        fingerprint: Option<String>,
        private_key: Option<String>,
    },
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedField {
    name: Option<String>,
    value: Option<String>,
    #[serde(serialize_with = "serialize_field_type", rename = "type")]
    ty: Option<rbw::api::FieldType>,
}

#[allow(clippy::trivially_copy_pass_by_ref, clippy::ref_option)]
fn serialize_field_type<S>(
    ty: &Option<rbw::api::FieldType>,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    match ty {
        Some(ty) => {
            let s = match ty {
                rbw::api::FieldType::Text => "text",
                rbw::api::FieldType::Hidden => "hidden",
                rbw::api::FieldType::Boolean => "boolean",
                rbw::api::FieldType::Linked => "linked",
            };
            serializer.serialize_some(&Some(s))
        }
        None => serializer.serialize_none(),
    }
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedHistoryEntry {
    last_used_date: String,
    password: String,
}

#[derive(Debug, Clone, serde::Serialize)]
#[cfg_attr(test, derive(Eq, PartialEq))]
struct DecryptedUri {
    uri: String,
    match_type: Option<rbw::api::UriMatchType>,
}

fn matches_url(
    url: &str,
    match_type: Option<rbw::api::UriMatchType>,
    given_url: &url::Url,
) -> bool {
    match match_type.unwrap_or(rbw::api::UriMatchType::Domain) {
        rbw::api::UriMatchType::Domain => {
            let Some(given_host_port) = host_port(given_url) else {
                return false;
            };
            if let Ok(self_url) = url::Url::parse(url) {
                if let Some(self_host_port) = host_port(&self_url) {
                    if self_url.scheme() == given_url.scheme()
                        && (self_host_port == given_host_port
                            || given_host_port
                                .ends_with(&format!(".{self_host_port}")))
                    {
                        return true;
                    }
                }
            }
            url == given_host_port
                || given_host_port.ends_with(&format!(".{url}"))
        }
        rbw::api::UriMatchType::Host => {
            let Some(given_host_port) = host_port(given_url) else {
                return false;
            };
            if let Ok(self_url) = url::Url::parse(url) {
                if let Some(self_host_port) = host_port(&self_url) {
                    if self_url.scheme() == given_url.scheme()
                        && self_host_port == given_host_port
                    {
                        return true;
                    }
                }
            }
            url == given_host_port
        }
        rbw::api::UriMatchType::StartsWith => {
            given_url.to_string().starts_with(url)
        }
        rbw::api::UriMatchType::Exact => {
            if given_url.path() == "/" {
                given_url.to_string().trim_end_matches('/')
                    == url.trim_end_matches('/')
            } else {
                given_url.to_string() == url
            }
        }
        rbw::api::UriMatchType::RegularExpression => {
            let Ok(rx) = regex::Regex::new(url) else {
                return false;
            };
            rx.is_match(given_url.as_ref())
        }
        rbw::api::UriMatchType::Never => false,
    }
}

fn host_port(url: &url::Url) -> Option<String> {
    let host = url.host_str()?;
    Some(
        url.port().map_or_else(
            || host.to_string(),
            |port| format!("{host}:{port}"),
        ),
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ListField {
    Id,
    Name,
    User,
    Folder,
    Uri,
    EntryType,
}

impl ListField {
    fn all() -> Vec<Self> {
        vec![
            Self::Id,
            Self::Name,
            Self::User,
            Self::Folder,
            Self::Uri,
            Self::EntryType,
        ]
    }
}

impl std::convert::TryFrom<&String> for ListField {
    type Error = anyhow::Error;

    fn try_from(s: &String) -> anyhow::Result<Self> {
        Ok(match s.as_str() {
            "name" => Self::Name,
            "id" => Self::Id,
            "user" => Self::User,
            "folder" => Self::Folder,
            "type" => Self::EntryType,
            _ => return Err(anyhow::anyhow!("unknown field {s}")),
        })
    }
}

const HELP_PW: &str = r"
# The first line of this file will be the password, and the remainder of the
# file (after any blank lines after the password) will be stored as a note.
# Lines with leading # will be ignored.
";

const HELP_NOTES: &str = r"
# The content of this file will be stored as a note.
# Lines with leading # will be ignored.
";

pub fn config_show() -> anyhow::Result<()> {
    let config = rbw::config::Config::load()?;
    serde_json::to_writer_pretty(std::io::stdout(), &config)
        .context("failed to write config to stdout")?;
    println!();

    Ok(())
}

pub fn config_set(key: &str, value: &str) -> anyhow::Result<()> {
    let mut config = rbw::config::Config::load()
        .unwrap_or_else(|_| rbw::config::Config::new());
    match key {
        "email" => config.email = Some(value.to_string()),
        "sso_id" => config.sso_id = Some(value.to_string()),
        "base_url" => config.base_url = Some(value.to_string()),
        "identity_url" => config.identity_url = Some(value.to_string()),
        "ui_url" => config.ui_url = Some(value.to_string()),
        "notifications_url" => {
            config.notifications_url = Some(value.to_string());
        }
        "client_cert_path" => {
            config.client_cert_path =
                Some(std::path::PathBuf::from(value.to_string()));
        }
        "lock_timeout" => {
            let timeout = value
                .parse()
                .context("failed to parse value for lock_timeout")?;
            if timeout == 0 {
                log::error!("lock_timeout must be greater than 0");
            } else {
                config.lock_timeout = timeout;
            }
        }
        "sync_interval" => {
            let interval = value
                .parse()
                .context("failed to parse value for sync_interval")?;
            config.sync_interval = interval;
        }
        "pinentry" => config.pinentry = value.to_string(),
        _ => return Err(anyhow::anyhow!("invalid config key: {key}")),
    }
    config.save()?;

    // drop in-memory keys, since they will be different if the email or url
    // changed. not using lock() because we don't want to require the agent to
    // be running (since this may be the user running `rbw config set
    // base_url` as the first operation), and stop_agent() already handles the
    // agent not running case gracefully.
    stop_agent()?;

    Ok(())
}

pub fn config_unset(key: &str) -> anyhow::Result<()> {
    let mut config = rbw::config::Config::load()
        .unwrap_or_else(|_| rbw::config::Config::new());
    match key {
        "email" => config.email = None,
        "sso_id" => config.sso_id = None,
        "base_url" => config.base_url = None,
        "identity_url" => config.identity_url = None,
        "ui_url" => config.ui_url = None,
        "notifications_url" => config.notifications_url = None,
        "client_cert_path" => config.client_cert_path = None,
        "lock_timeout" => {
            config.lock_timeout = rbw::config::default_lock_timeout();
        }
        "pinentry" => config.pinentry = rbw::config::default_pinentry(),
        _ => return Err(anyhow::anyhow!("invalid config key: {key}")),
    }
    config.save()?;

    // drop in-memory keys, since they will be different if the email or url
    // changed. not using lock() because we don't want to require the agent to
    // be running (since this may be the user running `rbw config set
    // base_url` as the first operation), and stop_agent() already handles the
    // agent not running case gracefully.
    stop_agent()?;

    Ok(())
}

fn clipboard_store(val: &str) -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::clipboard_store(val)?;

    Ok(())
}

pub fn register() -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::register()?;

    Ok(())
}

pub fn login() -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::login()?;

    Ok(())
}

pub fn unlock() -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::login()?;
    crate::actions::unlock()?;

    Ok(())
}

pub fn unlocked() -> anyhow::Result<()> {
    // not ensure_agent, because we don't want `rbw unlocked` to start the
    // agent if it's not running
    let _ = check_agent_version();
    crate::actions::unlocked()?;

    Ok(())
}

pub fn sync() -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::login()?;
    crate::actions::sync()?;

    Ok(())
}

pub fn list(fields: &[String], raw: bool) -> anyhow::Result<()> {
    let fields: Vec<ListField> = if raw {
        ListField::all()
    } else {
        fields
            .iter()
            .map(std::convert::TryFrom::try_from)
            .collect::<anyhow::Result<_>>()?
    };

    unlock()?;

    let db = load_db()?;
    let mut entries = decrypt_list_ciphers_with(
        &db.entries,
        &fields,
        crate::actions::decrypt,
    );
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));

    print_entry_list(&entries, &fields, raw)?;

    Ok(())
}

#[derive(Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
struct MatchFlags {
    ignore_case: bool,
    strict_username: bool,
    strict_folder: bool,
    exact: bool,
}

#[derive(Clone, Copy)]
#[allow(clippy::struct_excessive_bools)]
pub struct GetOptions<'a> {
    pub field: Option<&'a str>,
    pub full: bool,
    pub raw: bool,
    pub clipboard: bool,
    pub ignore_case: bool,
    pub list_fields: bool,
}

pub fn get(
    needle: Needle,
    user: Option<&str>,
    folder: Option<&str>,
    opts: GetOptions<'_>,
) -> anyhow::Result<()> {
    unlock()?;

    let db = load_db()?;

    let desc = format!(
        "{}{}",
        user.map_or_else(String::new, |s| format!("{s}@")),
        needle
    );

    let (_, decrypted) =
        find_entry(&db, needle, user, folder, opts.ignore_case)
            .with_context(|| format!("couldn't find entry for '{desc}'"))?;
    if opts.list_fields {
        decrypted.display_fields_list();
    } else if opts.raw {
        decrypted.display_json(&desc)?;
    } else if opts.full {
        decrypted.display_long(&desc, opts.clipboard);
    } else if let Some(field) = opts.field {
        decrypted.display_field(&desc, field, opts.clipboard);
    } else {
        decrypted.display_short(&desc, opts.clipboard);
    }

    Ok(())
}

fn print_entry_list(
    entries: &[DecryptedListCipher],
    fields: &[ListField],
    raw: bool,
) -> anyhow::Result<()> {
    if raw {
        serde_json::to_writer_pretty(std::io::stdout(), &entries)
            .context("failed to write entries to stdout".to_string())?;
        println!();
    } else {
        for entry in entries {
            let values: Vec<String> = fields
                .iter()
                .map(|field| match field {
                    ListField::Id => entry.id.clone(),
                    ListField::Name => entry.name.as_ref().map_or_else(
                        String::new,
                        std::string::ToString::to_string,
                    ),
                    ListField::User => entry.user.as_ref().map_or_else(
                        String::new,
                        std::string::ToString::to_string,
                    ),
                    ListField::Folder => entry.folder.as_ref().map_or_else(
                        String::new,
                        std::string::ToString::to_string,
                    ),
                    ListField::Uri => {
                        // "uri" is not listed in the TryFrom
                        // implementation, so there's no way to try to
                        // print it (and it's not clear what that would
                        // look like, since it's a list and not a single
                        // string)
                        unreachable!()
                    }
                    ListField::EntryType => {
                        entry.entry_type.as_ref().map_or_else(
                            String::new,
                            std::string::ToString::to_string,
                        )
                    }
                })
                .collect();

            // write to stdout but don't panic when pipe get's closed
            // this happens when piping stdout in a shell
            match writeln!(&mut std::io::stdout(), "{}", values.join("\t")) {
                Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                    Ok(())
                }
                res => res,
            }?;
        }
    }

    Ok(())
}

pub fn search(
    term: &str,
    fields: &[String],
    folder: Option<&str>,
    raw: bool,
) -> anyhow::Result<()> {
    let fields: Vec<ListField> = if raw {
        ListField::all()
    } else {
        fields
            .iter()
            .map(std::convert::TryFrom::try_from)
            .collect::<anyhow::Result<_>>()?
    };

    unlock()?;

    let db = load_db()?;

    let mut entries = search_entries_with(
        &db.entries,
        term,
        folder,
        crate::actions::decrypt,
    );
    entries.sort_unstable_by(|a, b| a.name.cmp(&b.name));

    print_entry_list(&entries, &fields, raw)?;

    Ok(())
}

pub fn code(
    needle: Needle,
    user: Option<&str>,
    folder: Option<&str>,
    clipboard: bool,
    ignore_case: bool,
) -> anyhow::Result<()> {
    unlock()?;

    let db = load_db()?;

    let desc = format!(
        "{}{}",
        user.map_or_else(String::new, |s| format!("{s}@")),
        needle
    );

    let (_, decrypted) =
        find_entry(&db, needle, user, folder, ignore_case)
            .with_context(|| format!("couldn't find entry for '{desc}'"))?;

    if let DecryptedData::Login { totp, .. } = decrypted.data {
        if let Some(totp) = totp {
            val_display_or_store(clipboard, &generate_totp(&totp)?);
        } else {
            return Err(anyhow::anyhow!(
                "entry does not contain a totp secret"
            ));
        }
    } else {
        return Err(anyhow::anyhow!("not a login entry"));
    }

    Ok(())
}

pub fn add(
    name: &str,
    username: Option<&str>,
    uris: &[(String, Option<rbw::api::UriMatchType>)],
    folder: Option<&str>,
) -> anyhow::Result<()> {
    unlock()?;

    let mut db = load_db()?;
    // unwrap is safe here because the call to unlock above is guaranteed to
    // populate these or error
    let mut access_token = db.access_token.as_ref().unwrap().clone();
    let refresh_token = db.refresh_token.as_ref().unwrap();

    let entry_key = crate::actions::generate_key(None)?;
    let name = crate::actions::encrypt(name, Some(&entry_key), None)?;

    let username = username
        .map(|username| {
            crate::actions::encrypt(username, Some(&entry_key), None)
        })
        .transpose()?;

    let contents = rbw::edit::edit("", HELP_PW)?;

    let (password, notes) = parse_editor(&contents);
    let password = password
        .map(|password| {
            crate::actions::encrypt(&password, Some(&entry_key), None)
        })
        .transpose()?;
    let notes = notes
        .map(|notes| crate::actions::encrypt(&notes, Some(&entry_key), None))
        .transpose()?;
    let uris = encrypt_uris_with(uris, |plaintext| {
        crate::actions::encrypt(plaintext, Some(&entry_key), None)
    })?;

    let mut folder_id = None;
    if let Some(folder_name) = folder {
        let (new_access_token, folders) =
            rbw::actions::list_folders(&access_token, refresh_token)?;
        if let Some(new_access_token) = new_access_token {
            access_token.clone_from(&new_access_token);
            db.access_token = Some(new_access_token);
            save_db(&db)?;
        }

        let folders: Vec<(String, String)> = folders
            .iter()
            .cloned()
            .map(|(id, name)| {
                Ok((id, crate::actions::decrypt(&name, None, None)?))
            })
            .collect::<anyhow::Result<_>>()?;

        for (id, name) in folders {
            if name == folder_name {
                folder_id = Some(id);
            }
        }
        if folder_id.is_none() {
            let (new_access_token, id) = rbw::actions::create_folder(
                &access_token,
                refresh_token,
                &crate::actions::encrypt(folder_name, None, None)?,
            )?;
            if let Some(new_access_token) = new_access_token {
                access_token.clone_from(&new_access_token);
                db.access_token = Some(new_access_token);
                save_db(&db)?;
            }
            folder_id = Some(id);
        }
    }

    if let (Some(access_token), ()) = rbw::actions::add(
        &access_token,
        refresh_token,
        db.user_id.as_deref(),
        &rbw::api::CipherAdd {
            name: &name,
            data: &rbw::db::EntryData::Login {
                username,
                password,
                uris,
                totp: None,
            },
            notes: notes.as_deref(),
            folder_id: folder_id.as_deref(),
            key: Some(&entry_key),
            reprompt: rbw::api::CipherRepromptType::None,
            favorite: None,
            collection_ids: None,
        },
    )? {
        db.access_token = Some(access_token);
        save_db(&db)?;
    }

    crate::actions::sync()?;

    Ok(())
}

pub fn generate(
    name: Option<&str>,
    username: Option<&str>,
    uris: &[(String, Option<rbw::api::UriMatchType>)],
    folder: Option<&str>,
    len: usize,
    ty: rbw::pwgen::Type,
) -> anyhow::Result<()> {
    let password = rbw::pwgen::pwgen(ty, len);
    println!("{password}");

    if let Some(name) = name {
        unlock()?;

        let mut db = load_db()?;
        // unwrap is safe here because the call to unlock above is guaranteed
        // to populate these or error
        let mut access_token = db.access_token.as_ref().unwrap().clone();
        let refresh_token = db.refresh_token.as_ref().unwrap();

        let entry_key = crate::actions::generate_key(None)?;
        let name = crate::actions::encrypt(name, Some(&entry_key), None)?;
        let username = username
            .map(|username| {
                crate::actions::encrypt(username, Some(&entry_key), None)
            })
            .transpose()?;
        let password =
            crate::actions::encrypt(&password, Some(&entry_key), None)?;
        let uris = encrypt_uris_with(uris, |plaintext| {
            crate::actions::encrypt(plaintext, Some(&entry_key), None)
        })?;

        let mut folder_id = None;
        if let Some(folder_name) = folder {
            let (new_access_token, folders) =
                rbw::actions::list_folders(&access_token, refresh_token)?;
            if let Some(new_access_token) = new_access_token {
                access_token.clone_from(&new_access_token);
                db.access_token = Some(new_access_token);
                save_db(&db)?;
            }

            let folders: Vec<(String, String)> = folders
                .iter()
                .cloned()
                .map(|(id, name)| {
                    Ok((id, crate::actions::decrypt(&name, None, None)?))
                })
                .collect::<anyhow::Result<_>>()?;

            for (id, name) in folders {
                if name == folder_name {
                    folder_id = Some(id);
                }
            }
            if folder_id.is_none() {
                let (new_access_token, id) = rbw::actions::create_folder(
                    &access_token,
                    refresh_token,
                    &crate::actions::encrypt(folder_name, None, None)?,
                )?;
                if let Some(new_access_token) = new_access_token {
                    access_token.clone_from(&new_access_token);
                    db.access_token = Some(new_access_token);
                    save_db(&db)?;
                }
                folder_id = Some(id);
            }
        }

        if let (Some(access_token), ()) = rbw::actions::add(
            &access_token,
            refresh_token,
            db.user_id.as_deref(),
            &rbw::api::CipherAdd {
                name: &name,
                data: &rbw::db::EntryData::Login {
                    username,
                    password: Some(password),
                    uris,
                    totp: None,
                },
                notes: None,
                folder_id: folder_id.as_deref(),
                key: Some(&entry_key),
                reprompt: rbw::api::CipherRepromptType::None,
                favorite: None,
                collection_ids: None,
            },
        )? {
            db.access_token = Some(access_token);
            save_db(&db)?;
        }

        crate::actions::sync()?;
    }

    Ok(())
}

const SSH_PASSPHRASE_ATTEMPTS: u32 = 3;

pub fn ssh_generate(
    name: &str,
    algorithm: Option<rbw::sshkey::Algorithm>,
    bits: Option<u32>,
    comment: Option<&str>,
    folder: Option<&str>,
) -> anyhow::Result<()> {
    if algorithm.is_none() {
        eprintln!(
            "note: defaulting to ssh-mldsa44-ed25519, which requires \
             OpenSSH >= 10.6p2 on the client and server; pass --algorithm \
             ed25519 for broader compatibility"
        );
    }
    let key = rbw::sshkey::generate(
        algorithm.unwrap_or(rbw::sshkey::Algorithm::MlDsa44Ed25519),
        bits,
        comment.unwrap_or(""),
    )?;
    let material = rbw::sshkey::key_material(&key, None)?;
    ssh_store(name, &material, folder)?;
    println!("{}", material.public_key);
    Ok(())
}

pub fn ssh_import(
    name: &str,
    path: &std::path::Path,
    comment: Option<&str>,
    folder: Option<&str>,
) -> anyhow::Result<()> {
    let pem = read_ssh_private_key_file(path)?;
    let mut key = rbw::sshkey::parse_private_key(&pem)?;
    if key.is_encrypted() {
        key = decrypt_ssh_private_key(&key)?;
    }
    if let Some(bits) = rbw::sshkey::rsa_bits(&key) {
        if bits < rbw::sshkey::MIN_RSA_BITS {
            eprintln!(
                "warning: importing a {bits}-bit RSA key; keys smaller than \
                 {} bits are considered weak",
                rbw::sshkey::MIN_RSA_BITS
            );
        }
    }
    let material = rbw::sshkey::key_material(&key, comment)?;
    ssh_store(name, &material, folder)?;
    println!("{}", material.public_key);
    Ok(())
}

fn read_ssh_private_key_file(
    path: &std::path::Path,
) -> anyhow::Result<zeroize::Zeroizing<String>> {
    use std::io::Read as _;

    let display = path.display();
    let meta = std::fs::metadata(path)
        .with_context(|| format!("failed to stat {display}"))?;
    if !meta.is_file() {
        anyhow::bail!("{display} is not a regular file");
    }
    if meta.len() > rbw::sshkey::MAX_IMPORT_SIZE {
        anyhow::bail!(
            "{display} is larger than {} bytes",
            rbw::sshkey::MAX_IMPORT_SIZE
        );
    }
    let mut buf = zeroize::Zeroizing::new(Vec::new());
    std::fs::File::open(path)
        .with_context(|| format!("failed to open {display}"))?
        .take(rbw::sshkey::MAX_IMPORT_SIZE + 1)
        .read_to_end(&mut buf)
        .with_context(|| format!("failed to read {display}"))?;
    if u64::try_from(buf.len())? > rbw::sshkey::MAX_IMPORT_SIZE {
        anyhow::bail!(
            "{display} is larger than {} bytes",
            rbw::sshkey::MAX_IMPORT_SIZE
        );
    }
    let text = std::str::from_utf8(&buf)
        .map_err(|_| anyhow::anyhow!("{display} is not a text file"))?;
    Ok(zeroize::Zeroizing::new(text.to_string()))
}

fn decrypt_ssh_private_key(
    key: &ssh_key::PrivateKey,
) -> anyhow::Result<ssh_key::PrivateKey> {
    let pinentry = rbw::config::Config::load()?.pinentry;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .context("failed to start async runtime")?;
    let environment = crate::actions::get_environment();
    let mut err: Option<&str> = None;
    for _ in 0..SSH_PASSPHRASE_ATTEMPTS {
        // The prompt texts are static so nothing user-controlled reaches
        // the Assuan protocol.
        let passphrase = runtime
            .block_on(rbw::pinentry::getpin(
                &pinentry,
                "Passphrase",
                "Enter the passphrase of the SSH private key to import",
                err,
                &environment,
                false,
            ))
            .context("failed to read passphrase from pinentry")?;
        if let Ok(decrypted) = key.decrypt(passphrase.password()) {
            return Ok(decrypted);
        }
        err = Some("Incorrect passphrase, please try again");
    }
    anyhow::bail!(
        "failed to decrypt private key after {SSH_PASSPHRASE_ATTEMPTS} \
         attempts"
    )
}

fn ssh_duplicate_exists_with<F>(
    entries: &[rbw::db::Entry],
    name: &str,
    folder: Option<&str>,
    decrypt: F,
) -> bool
where
    F: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
{
    entries.iter().any(|entry| {
        if entry.org_id.is_some()
            || !matches!(entry.data, rbw::db::EntryData::SshKey { .. })
        {
            return false;
        }
        let Ok(entry_name) = decrypt(&entry.name, entry.key.as_deref(), None)
        else {
            return false;
        };
        if entry_name != name {
            return false;
        }
        let entry_folder = match entry.folder.as_deref() {
            Some(folder) => match decrypt(folder, None, None) {
                Ok(folder) => Some(folder),
                Err(_) => return false,
            },
            None => None,
        };
        entry_folder.as_deref() == folder
    })
}

fn ssh_store(
    name: &str,
    material: &rbw::sshkey::KeyMaterial,
    folder: Option<&str>,
) -> anyhow::Result<()> {
    unlock()?;
    crate::actions::sync()?;

    let mut db = load_db()?;
    if ssh_duplicate_exists_with(
        &db.entries,
        name,
        folder,
        crate::actions::decrypt,
    ) {
        anyhow::bail!(
            "an SSH key named '{name}' already exists{}",
            folder.map_or_else(String::new, |f| format!(" in folder '{f}'"))
        );
    }
    // unwrap is safe here because the call to unlock above is guaranteed to
    // populate these or error
    let mut access_token = db.access_token.as_ref().unwrap().clone();
    let refresh_token = db.refresh_token.as_ref().unwrap();

    let entry_key = crate::actions::generate_key(None)?;
    let enc_name = crate::actions::encrypt(name, Some(&entry_key), None)?;
    let enc_private = crate::actions::encrypt(
        &material.private_key,
        Some(&entry_key),
        None,
    )?;
    let enc_public = crate::actions::encrypt(
        &material.public_key,
        Some(&entry_key),
        None,
    )?;
    let enc_fingerprint = crate::actions::encrypt(
        &material.fingerprint,
        Some(&entry_key),
        None,
    )?;

    let mut folder_id = None;
    if let Some(folder_name) = folder {
        let (new_access_token, folders) =
            rbw::actions::list_folders(&access_token, refresh_token)?;
        if let Some(new_access_token) = new_access_token {
            access_token.clone_from(&new_access_token);
            db.access_token = Some(new_access_token);
            save_db(&db)?;
        }
        for (id, enc_folder) in folders {
            if crate::actions::decrypt(&enc_folder, None, None)?
                == folder_name
            {
                folder_id = Some(id);
            }
        }
        if folder_id.is_none() {
            let (new_access_token, id) = rbw::actions::create_folder(
                &access_token,
                refresh_token,
                &crate::actions::encrypt(folder_name, None, None)?,
            )?;
            if let Some(new_access_token) = new_access_token {
                access_token.clone_from(&new_access_token);
                db.access_token = Some(new_access_token);
                save_db(&db)?;
            }
            folder_id = Some(id);
        }
    }

    if let (Some(access_token), ()) = rbw::actions::add(
        &access_token,
        refresh_token,
        db.user_id.as_deref(),
        &rbw::api::CipherAdd {
            name: &enc_name,
            data: &rbw::db::EntryData::SshKey {
                private_key: Some(enc_private),
                public_key: Some(enc_public),
                fingerprint: Some(enc_fingerprint),
            },
            notes: None,
            folder_id: folder_id.as_deref(),
            key: Some(&entry_key),
            reprompt: rbw::api::CipherRepromptType::None,
            favorite: None,
            collection_ids: None,
        },
    )? {
        db.access_token = Some(access_token);
        save_db(&db)?;
    }

    crate::actions::sync()?;

    Ok(())
}

const ROTATED_AT_FIELD: &str = "rotated_at";

/// Non-sensitive view of an `SSH Key` entry. Built without ever decrypting
/// `private_key` or `FieldType::Hidden` values, so it cannot trigger a
/// `reprompt = 1` prompt.
#[derive(Debug, Clone)]
struct SshKeyMeta {
    id: String,
    name: String,
    folder: Option<String>,
    public_key: Option<String>,
    info: rbw::sshkey::PublicInfo,
    rotated_at: Option<String>,
    creation_date: Option<String>,
    revision_date: Option<String>,
}

fn is_ssh_key(entry: &rbw::db::Entry) -> bool {
    matches!(entry.data, rbw::db::EntryData::SshKey { .. })
}

fn ssh_key_meta_with<F>(
    entry: &rbw::db::Entry,
    decrypt: F,
) -> Option<SshKeyMeta>
where
    F: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
{
    let rbw::db::EntryData::SshKey { public_key, .. } = &entry.data else {
        return None;
    };
    let name = match decrypt(
        &entry.name,
        entry.key.as_deref(),
        entry.org_id.as_deref(),
    ) {
        Ok(name) => name,
        Err(e) => {
            log::warn!("skipping undecryptable entry {}: {e}", entry.id);
            return None;
        }
    };
    let folder = decrypt_optional_field_with(
        "folder name",
        entry.folder.as_deref(),
        None,
        None,
        &decrypt,
    );
    let public_key = decrypt_optional_field_with(
        "public key",
        public_key.as_deref(),
        entry.key.as_deref(),
        entry.org_id.as_deref(),
        &decrypt,
    );
    let rotated_at = entry
        .fields
        .iter()
        .filter(|f| matches!(f.ty, None | Some(rbw::api::FieldType::Text)))
        .find(|f| {
            decrypt_optional_field_with(
                "field name",
                f.name.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                &decrypt,
            )
            .as_deref()
                == Some(ROTATED_AT_FIELD)
        })
        .and_then(|f| {
            decrypt_optional_field_with(
                "rotated_at",
                f.value.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                &decrypt,
            )
        });
    let info = rbw::sshkey::inspect_public_key(public_key.as_deref());
    Some(SshKeyMeta {
        id: entry.id.clone(),
        name,
        folder,
        public_key,
        info,
        rotated_at,
        creation_date: entry.creation_date.clone(),
        revision_date: entry.revision_date.clone(),
    })
}

/// Metadata for every `SSH Key` entry, plus how many were skipped because
/// they could not be decrypted.
fn collect_ssh_metas_with<F>(
    entries: &[rbw::db::Entry],
    decrypt: F,
) -> (Vec<SshKeyMeta>, usize)
where
    F: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
{
    let mut skipped = 0;
    let metas = entries
        .iter()
        .filter(|e| is_ssh_key(e))
        .filter_map(|entry| {
            let meta = ssh_key_meta_with(entry, &decrypt);
            if meta.is_none() {
                skipped += 1;
            }
            meta
        })
        .collect();
    (metas, skipped)
}

/// Find a single `SSH Key` entry by name or UUID, ignoring every other
/// entry type.
fn find_ssh_entry(
    db: &rbw::db::Db,
    needle: &Needle,
    folder: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<rbw::db::Entry> {
    if matches!(needle, Needle::Uri(_)) {
        anyhow::bail!("SSH keys are looked up by name or UUID, not by URL");
    }
    let ssh_entries: Vec<rbw::db::Entry> = db
        .entries
        .iter()
        .filter(|e| is_ssh_key(e))
        .cloned()
        .collect();
    let ciphers =
        collect_search_ciphers_with(&ssh_entries, crate::actions::decrypt);
    let (entry, _) =
        find_entry_raw(&ciphers, needle, None, folder, ignore_case)?;
    Ok(entry)
}

/// The timestamp used for age checks: `rotated_at`, then `creationDate`,
/// then `revisionDate`, skipping malformed values with a warning.
#[derive(Debug, Default, Eq, PartialEq)]
struct EffectiveTimestamp {
    raw: Option<String>,
    secs: Option<i64>,
    warnings: Vec<String>,
}

fn effective_timestamp(meta: &SshKeyMeta) -> EffectiveTimestamp {
    let mut result = EffectiveTimestamp::default();
    for (label, value) in [
        ("rotated_at", &meta.rotated_at),
        ("creationDate", &meta.creation_date),
        ("revisionDate", &meta.revision_date),
    ] {
        let Some(raw) = value.as_deref().filter(|v| !v.trim().is_empty())
        else {
            continue;
        };
        if let Ok(secs) = rbw::timestamp::parse_rfc3339(raw) {
            result.raw = Some(raw.to_string());
            result.secs = Some(secs);
            return result;
        }
        result.warnings.push(format!(
            "malformed {label} timestamp {:?}",
            rbw::sshkey::sanitize_comment(raw)
        ));
    }
    result
}

fn one_line(s: &str) -> String {
    s.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .collect()
}

fn dash_or<T: std::string::ToString>(v: Option<&T>) -> String {
    v.map_or_else(|| "-".to_string(), std::string::ToString::to_string)
}

#[derive(serde::Serialize)]
struct SshListRow<'a> {
    id: &'a str,
    name: &'a str,
    folder: Option<&'a str>,
    algorithm: &'a str,
    bits: Option<u32>,
    fingerprint: &'a str,
    public_key: Option<&'a str>,
    rotated_at: Option<&'a str>,
    creation_date: Option<&'a str>,
    revision_date: Option<&'a str>,
}

fn ssh_list_json(metas: &[SshKeyMeta]) -> anyhow::Result<String> {
    let rows: Vec<SshListRow> = metas
        .iter()
        .map(|m| SshListRow {
            id: &m.id,
            name: &m.name,
            folder: m.folder.as_deref(),
            algorithm: &m.info.algorithm,
            bits: m.info.bits,
            fingerprint: &m.info.fingerprint,
            public_key: m.public_key.as_deref(),
            rotated_at: m.rotated_at.as_deref(),
            creation_date: m.creation_date.as_deref(),
            revision_date: m.revision_date.as_deref(),
        })
        .collect();
    Ok(serde_json::to_string_pretty(&rows)?)
}

fn ssh_list_tsv(metas: &[SshKeyMeta]) -> Vec<String> {
    metas
        .iter()
        .map(|m| {
            [
                one_line(&m.name),
                one_line(m.folder.as_deref().unwrap_or("")),
                m.info.algorithm.clone(),
                dash_or(m.info.bits.as_ref()),
                m.info.fingerprint.clone(),
                effective_timestamp(m)
                    .raw
                    .map_or_else(|| "-".to_string(), |r| one_line(&r)),
            ]
            .join("\t")
        })
        .collect()
}

fn print_lines(lines: &[String]) -> anyhow::Result<()> {
    for line in lines {
        match writeln!(&mut std::io::stdout(), "{line}") {
            Err(e) if e.kind() == std::io::ErrorKind::BrokenPipe => {
                return Ok(());
            }
            res => res?,
        }
    }
    Ok(())
}

pub fn ssh_list(raw: bool) -> anyhow::Result<()> {
    unlock()?;
    let db = load_db()?;
    let (mut metas, _) =
        collect_ssh_metas_with(&db.entries, crate::actions::decrypt);
    metas.sort_by(|a, b| a.name.cmp(&b.name));
    if raw {
        println!("{}", ssh_list_json(&metas)?);
    } else {
        print_lines(&ssh_list_tsv(&metas))?;
    }
    Ok(())
}

pub fn ssh_inspect(
    needle: &Needle,
    folder: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<()> {
    unlock()?;
    let db = load_db()?;
    let entry = find_ssh_entry(&db, needle, folder, ignore_case)?;
    let meta = ssh_key_meta_with(&entry, crate::actions::decrypt)
        .context("failed to decrypt SSH key entry")?;
    let notes = decrypt_optional_field_with(
        "notes",
        entry.notes.as_deref(),
        entry.key.as_deref(),
        entry.org_id.as_deref(),
        crate::actions::decrypt,
    );
    let fields: Vec<(String, Option<String>)> = entry
        .fields
        .iter()
        .filter_map(|f| {
            let name = decrypt_optional_field_with(
                "field name",
                f.name.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                crate::actions::decrypt,
            )?;
            if f.ty == Some(rbw::api::FieldType::Hidden) {
                return Some((name, None));
            }
            let value = decrypt_optional_field_with(
                "field value",
                f.value.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                crate::actions::decrypt,
            )
            .unwrap_or_default();
            Some((name, Some(value)))
        })
        .collect();
    print_lines(&ssh_inspect_lines(&meta, notes.as_deref(), &fields))
}

fn ssh_inspect_lines(
    meta: &SshKeyMeta,
    notes: Option<&str>,
    fields: &[(String, Option<String>)],
) -> Vec<String> {
    let mut lines = vec![
        format!("Name: {}", one_line(&meta.name)),
        format!(
            "Folder: {}",
            meta.folder
                .as_deref()
                .map_or_else(|| "-".to_string(), one_line)
        ),
        format!("Algorithm: {}", meta.info.algorithm),
        format!("Bits: {}", dash_or(meta.info.bits.as_ref())),
        format!("Fingerprint: {}", meta.info.fingerprint),
        format!("Comment: {}", meta.info.comment),
    ];
    for (label, value) in [
        ("Rotated at", &meta.rotated_at),
        ("Created", &meta.creation_date),
        ("Revised", &meta.revision_date),
    ] {
        if let Some(value) = value {
            lines.push(format!("{label}: {}", one_line(value)));
        }
    }
    lines.push(format!(
        "Public key: {}",
        meta.public_key
            .as_deref()
            .map_or_else(|| "-".to_string(), one_line)
    ));
    for (name, value) in fields {
        lines.push(format!(
            "{}: {}",
            one_line(name),
            value
                .as_deref()
                .map_or_else(|| "<hidden>".to_string(), one_line)
        ));
    }
    if let Some(notes) = notes.filter(|n| !n.is_empty()) {
        lines.push(String::new());
        lines.push(notes.to_string());
    }
    lines
}

#[derive(Debug, Eq, PartialEq)]
struct AuditResult {
    statuses: Vec<&'static str>,
    effective_timestamp: Option<String>,
    age_days: Option<i64>,
    warnings: Vec<String>,
}

impl AuditResult {
    fn has_problem(&self) -> bool {
        self.statuses != ["ok"] || !self.warnings.is_empty()
    }
}

fn audit_key(
    meta: &SshKeyMeta,
    max_age_days: Option<u64>,
    now_secs: i64,
) -> AuditResult {
    let effective = effective_timestamp(meta);
    let mut warnings = effective.warnings;
    let mut statuses = Vec::new();
    if meta.info.health != rbw::sshkey::Health::Ok {
        statuses.push(meta.info.health.as_str());
    }
    let age_secs = effective.secs.map(|secs| (now_secs - secs).max(0));
    if let Some(max) = max_age_days {
        match age_secs {
            Some(age) => {
                let limit = i64::try_from(max)
                    .unwrap_or(i64::MAX)
                    .saturating_mul(86_400);
                if age > limit {
                    statuses.push("stale");
                }
            }
            None => warnings.push(
                "no usable timestamp to check --max-age against; \
                 run `rbw sync` to fetch item dates"
                    .to_string(),
            ),
        }
    }
    if statuses.is_empty() {
        statuses.push("ok");
    }
    AuditResult {
        statuses,
        effective_timestamp: effective.raw,
        age_days: age_secs.map(|a| a / 86_400),
        warnings,
    }
}

#[derive(serde::Serialize)]
struct AuditRow<'a> {
    id: &'a str,
    name: &'a str,
    folder: Option<&'a str>,
    algorithm: &'a str,
    bits: Option<u32>,
    fingerprint: &'a str,
    status: &'a [&'static str],
    rotated_at: Option<&'a str>,
    creation_date: Option<&'a str>,
    revision_date: Option<&'a str>,
    effective_timestamp: Option<&'a str>,
    age_days: Option<i64>,
    warnings: &'a [String],
}

fn audit_json(rows: &[(SshKeyMeta, AuditResult)]) -> anyhow::Result<String> {
    let rows: Vec<AuditRow> = rows
        .iter()
        .map(|(m, r)| AuditRow {
            id: &m.id,
            name: &m.name,
            folder: m.folder.as_deref(),
            algorithm: &m.info.algorithm,
            bits: m.info.bits,
            fingerprint: &m.info.fingerprint,
            status: &r.statuses,
            rotated_at: m.rotated_at.as_deref(),
            creation_date: m.creation_date.as_deref(),
            revision_date: m.revision_date.as_deref(),
            effective_timestamp: r.effective_timestamp.as_deref(),
            age_days: r.age_days,
            warnings: &r.warnings,
        })
        .collect();
    Ok(serde_json::to_string_pretty(&rows)?)
}

fn audit_tsv(rows: &[(SshKeyMeta, AuditResult)]) -> Vec<String> {
    rows.iter()
        .map(|(m, r)| {
            [
                one_line(&m.name),
                one_line(m.folder.as_deref().unwrap_or("")),
                m.info.algorithm.clone(),
                dash_or(m.info.bits.as_ref()),
                r.statuses.join(","),
                r.effective_timestamp
                    .as_deref()
                    .map_or_else(|| "-".to_string(), one_line),
                dash_or(r.age_days.as_ref()),
            ]
            .join("\t")
        })
        .collect()
}

/// Whether `--strict` should fail the run.
fn audit_should_fail(
    rows: &[(SshKeyMeta, AuditResult)],
    skipped: usize,
) -> bool {
    skipped > 0 || rows.iter().any(|(_, r)| r.has_problem())
}

pub fn ssh_audit(
    max_age_days: Option<u64>,
    strict: bool,
    raw: bool,
) -> anyhow::Result<()> {
    unlock()?;
    let db = load_db()?;
    let (mut metas, skipped) =
        collect_ssh_metas_with(&db.entries, crate::actions::decrypt);
    metas.sort_by(|a, b| a.name.cmp(&b.name));
    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .context("system time is before unix epoch")?
            .as_secs(),
    )?;
    let rows: Vec<(SshKeyMeta, AuditResult)> = metas
        .into_iter()
        .map(|m| {
            let r = audit_key(&m, max_age_days, now);
            (m, r)
        })
        .collect();
    for (m, r) in &rows {
        for w in &r.warnings {
            eprintln!("warning: {}: {w}", one_line(&m.name));
        }
    }
    if skipped > 0 {
        eprintln!(
            "warning: skipped {skipped} undecryptable SSH key entr{}",
            if skipped == 1 { "y" } else { "ies" }
        );
    }
    if raw {
        println!("{}", audit_json(&rows)?);
    } else {
        print_lines(&audit_tsv(&rows))?;
    }
    if strict && audit_should_fail(&rows, skipped) {
        anyhow::bail!("SSH key audit found problems (--strict)");
    }
    Ok(())
}

pub struct SshRotateArgs<'a> {
    pub needle: &'a Needle,
    pub folder: Option<&'a str>,
    pub ignore_case: bool,
    pub algorithm: Option<rbw::sshkey::Algorithm>,
    pub bits: Option<u32>,
    pub comment: Option<&'a str>,
    pub yes: bool,
}

#[derive(Debug, Eq, PartialEq)]
enum RotateConfirm {
    Skip,
    Prompt,
}

fn rotate_confirm_mode(
    yes: bool,
    stdin_is_tty: bool,
) -> anyhow::Result<RotateConfirm> {
    if yes {
        Ok(RotateConfirm::Skip)
    } else if stdin_is_tty {
        Ok(RotateConfirm::Prompt)
    } else {
        anyhow::bail!(
            "refusing to rotate without confirmation: stdin is not a \
             terminal, pass --yes to rotate non-interactively"
        )
    }
}

fn is_affirmative(answer: &str) -> bool {
    matches!(answer.trim().to_ascii_lowercase().as_str(), "y" | "yes")
}

fn algorithm_from_public(name: &str) -> Option<rbw::sshkey::Algorithm> {
    use rbw::sshkey::Algorithm;
    match name {
        "ssh-mldsa44-ed25519" => Some(Algorithm::MlDsa44Ed25519),
        "ssh-ed25519" => Some(Algorithm::Ed25519),
        "ecdsa-sha2-nistp256" => Some(Algorithm::EcdsaP256),
        "ecdsa-sha2-nistp384" => Some(Algorithm::EcdsaP384),
        "ecdsa-sha2-nistp521" => Some(Algorithm::EcdsaP521),
        "ssh-rsa" => Some(Algorithm::Rsa),
        _ => None,
    }
}

fn algorithm_label(
    algorithm: rbw::sshkey::Algorithm,
    bits: Option<u32>,
) -> String {
    use rbw::sshkey::Algorithm;
    match algorithm {
        Algorithm::MlDsa44Ed25519 => "ssh-mldsa44-ed25519".to_string(),
        Algorithm::Ed25519 => "ssh-ed25519".to_string(),
        Algorithm::EcdsaP256 => "ecdsa-sha2-nistp256".to_string(),
        Algorithm::EcdsaP384 => "ecdsa-sha2-nistp384".to_string(),
        Algorithm::EcdsaP521 => "ecdsa-sha2-nistp521".to_string(),
        Algorithm::Rsa => format!(
            "ssh-rsa ({} bits)",
            bits.unwrap_or(rbw::sshkey::DEFAULT_RSA_BITS)
        ),
    }
}

/// Pick the algorithm and RSA size for the replacement key: keep the current
/// one unless overridden, upgrade weak RSA keys, and refuse to guess for
/// keys whose algorithm cannot be reused.
fn resolve_rotation_key(
    info: &rbw::sshkey::PublicInfo,
    algorithm: Option<rbw::sshkey::Algorithm>,
    bits: Option<u32>,
) -> anyhow::Result<(rbw::sshkey::Algorithm, Option<u32>)> {
    use rbw::sshkey::{
        Algorithm, DEFAULT_RSA_BITS, MAX_RSA_BITS, MIN_RSA_BITS,
    };

    let current = algorithm_from_public(&info.algorithm);
    let Some(algorithm) = algorithm.or(current) else {
        anyhow::bail!(
            "the current key ({}) cannot be rotated with the same \
             algorithm, pass --algorithm to choose the new one",
            info.algorithm
        );
    };
    let bits = match (algorithm, bits) {
        (Algorithm::Rsa, None) => Some(match (current, info.bits) {
            (Some(Algorithm::Rsa), Some(old))
                if (MIN_RSA_BITS..=MAX_RSA_BITS).contains(&old) =>
            {
                old
            }
            _ => DEFAULT_RSA_BITS,
        }),
        (_, bits) => bits,
    };
    rbw::sshkey::validate_bits(algorithm, bits)?;
    Ok((algorithm, bits))
}

/// The previously stored fingerprint, else the one derived from the public
/// key, if any.
fn old_fingerprint_with<F>(
    entry: &rbw::db::Entry,
    info: &rbw::sshkey::PublicInfo,
    decrypt: F,
) -> Option<String>
where
    F: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
{
    let stored = match &entry.data {
        rbw::db::EntryData::SshKey { fingerprint, .. } => {
            decrypt_optional_field_with(
                "fingerprint",
                fingerprint.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                decrypt,
            )
        }
        _ => None,
    };
    stored.filter(|fp| !fp.is_empty()).or_else(|| {
        (info.fingerprint != "-").then(|| info.fingerprint.clone())
    })
}

fn rotation_note(now: &str, old_fingerprint: Option<&str>) -> String {
    format!(
        "Rotated {now}: previous fingerprint {}",
        old_fingerprint.unwrap_or("unknown")
    )
}

fn append_rotation_note(existing: Option<&str>, line: &str) -> String {
    existing
        .filter(|notes| !notes.trim().is_empty())
        .map_or_else(
            || line.to_string(),
            |notes| format!("{}\n\n{line}", notes.trim_end()),
        )
}

/// Decrypts only what `rotate` needs to rewrite: the notes and the custom
/// field names. Any failure aborts, so a rotation can never silently drop or
/// corrupt them.
fn decrypt_rotation_context_with<F>(
    entry: &rbw::db::Entry,
    decrypt: F,
) -> anyhow::Result<(Option<String>, Vec<Option<String>>)>
where
    F: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
{
    let key = entry.key.as_deref();
    let org_id = entry.org_id.as_deref();
    let notes = entry
        .notes
        .as_deref()
        .map(|notes| decrypt(notes, key, org_id))
        .transpose()
        .context("failed to decrypt the notes, nothing was changed")?;
    let names = entry
        .fields
        .iter()
        .map(|field| {
            field
                .name
                .as_deref()
                .map(|name| decrypt(name, key, org_id))
                .transpose()
        })
        .collect::<anyhow::Result<Vec<_>>>()
        .context(
            "failed to decrypt a custom field name, nothing was changed",
        )?;
    Ok((notes, names))
}

struct RotatedParts {
    data: rbw::db::EntryData,
    notes: String,
    fields: Vec<rbw::db::Field>,
}

/// Build the new encrypted payload parts. `Hidden` fields (and everything
/// else but `rotated_at`) are carried over verbatim as cipherstrings.
fn build_rotated_parts_with<D, E>(
    entry: &rbw::db::Entry,
    material: &rbw::sshkey::KeyMaterial,
    now: &str,
    old_fingerprint: Option<&str>,
    decrypt: D,
    encrypt: E,
) -> anyhow::Result<RotatedParts>
where
    D: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
    E: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
{
    let key = entry.key.as_deref();
    let org_id = entry.org_id.as_deref();
    let (notes, names) = decrypt_rotation_context_with(entry, decrypt)?;

    let notes = encrypt(
        &append_rotation_note(
            notes.as_deref(),
            &rotation_note(now, old_fingerprint),
        ),
        key,
        org_id,
    )?;

    let mut fields = entry.fields.clone();
    let rotated = fields.iter().zip(&names).position(|(field, name)| {
        matches!(field.ty, None | Some(rbw::api::FieldType::Text))
            && name.as_deref() == Some(ROTATED_AT_FIELD)
    });
    let rotated_value = encrypt(now, key, org_id)?;
    if let Some(index) = rotated {
        fields[index].value = Some(rotated_value);
    } else {
        fields.push(rbw::db::Field {
            ty: Some(rbw::api::FieldType::Text),
            name: Some(encrypt(ROTATED_AT_FIELD, key, org_id)?),
            value: Some(rotated_value),
            linked_id: None,
        });
    }

    let data = rbw::db::EntryData::SshKey {
        private_key: Some(encrypt(&material.private_key, key, org_id)?),
        public_key: Some(encrypt(&material.public_key, key, org_id)?),
        fingerprint: Some(encrypt(&material.fingerprint, key, org_id)?),
    };
    Ok(RotatedParts {
        data,
        notes,
        fields,
    })
}

/// Fail unless the entry is still there with the `revisionDate` seen before
/// the confirmation.
fn check_revision_unchanged(
    before: &rbw::db::Entry,
    after: Option<&rbw::db::Entry>,
) -> anyhow::Result<()> {
    let Some(after) = after else {
        anyhow::bail!(
            "the SSH key entry no longer exists, rotation aborted and \
             nothing was changed"
        );
    };
    match (&before.revision_date, &after.revision_date) {
        (Some(old), Some(new)) if old == new => Ok(()),
        (Some(_), Some(_)) => anyhow::bail!(
            "the SSH key entry was modified elsewhere while waiting, \
             rotation aborted and nothing was changed; run it again"
        ),
        _ => anyhow::bail!(
            "cannot verify the entry's revision date, rotation aborted and \
             nothing was changed"
        ),
    }
}

fn confirm_rotation(
    meta: &SshKeyMeta,
    new_algorithm: rbw::sshkey::Algorithm,
    new_bits: Option<u32>,
) -> anyhow::Result<()> {
    use std::io::BufRead as _;

    eprintln!(
        "Rotate SSH key '{}'{}?",
        one_line(&meta.name),
        meta.folder
            .as_deref()
            .map_or_else(String::new, |f| format!(" in '{}'", one_line(f)))
    );
    eprintln!(
        "  current: {} {}",
        meta.info.algorithm, meta.info.fingerprint
    );
    eprintln!("  new:     {}", algorithm_label(new_algorithm, new_bits));
    eprintln!(
        "The old private key is replaced and not kept; deploy the new \
         public key before removing the old one."
    );
    eprint!("Continue? [y/N] ");
    std::io::stderr().flush()?;
    let mut answer = String::new();
    std::io::stdin().lock().read_line(&mut answer)?;
    if !is_affirmative(&answer) {
        anyhow::bail!("rotation cancelled");
    }
    Ok(())
}

pub fn ssh_rotate(args: &SshRotateArgs<'_>) -> anyhow::Result<()> {
    use std::io::IsTerminal as _;

    let confirm =
        rotate_confirm_mode(args.yes, std::io::stdin().is_terminal())?;

    unlock()?;
    crate::actions::sync()?;
    let db = load_db()?;
    let entry =
        find_ssh_entry(&db, args.needle, args.folder, args.ignore_case)?;
    let meta = ssh_key_meta_with(&entry, crate::actions::decrypt)
        .context("failed to decrypt SSH key entry")?;
    let (algorithm, bits) =
        resolve_rotation_key(&meta.info, args.algorithm, args.bits)?;
    decrypt_rotation_context_with(&entry, crate::actions::decrypt)?;
    let old_fingerprint =
        old_fingerprint_with(&entry, &meta.info, crate::actions::decrypt);

    if confirm == RotateConfirm::Prompt {
        confirm_rotation(&meta, algorithm, bits)?;
    }
    crate::actions::reprompt(&entry.id)?;

    // The vault may have changed while waiting for the confirmation or the
    // master password; never overwrite a newer revision.
    crate::actions::sync()?;
    let mut db = load_db()?;
    let fresh = db
        .entries
        .iter()
        .find(|e| e.id == entry.id && is_ssh_key(e))
        .cloned();
    check_revision_unchanged(&entry, fresh.as_ref())?;
    let Some(entry) = fresh else {
        anyhow::bail!("the SSH key entry no longer exists");
    };

    let key = rbw::sshkey::generate(
        algorithm,
        bits,
        args.comment.unwrap_or(&meta.info.comment),
    )?;
    let material = rbw::sshkey::key_material(&key, None)?;
    let now = rbw::timestamp::format_rfc3339(std::time::SystemTime::now())?;
    let parts = build_rotated_parts_with(
        &entry,
        &material,
        &now,
        old_fingerprint.as_deref(),
        crate::actions::decrypt,
        |plaintext, key, org_id| {
            crate::actions::encrypt(plaintext, key, org_id)
        },
    )?;

    let access_token = db.access_token.as_ref().unwrap();
    let refresh_token = db.refresh_token.as_ref().unwrap();
    if let (Some(access_token), ()) = rbw::actions::edit(
        access_token,
        refresh_token,
        db.user_id.as_deref(),
        &rbw::api::CipherEdit {
            id: &entry.id,
            org_id: entry.org_id.as_deref(),
            name: &entry.name,
            data: &parts.data,
            fields: &parts.fields,
            notes: Some(&parts.notes),
            folder_uuid: entry.folder_id.as_deref(),
            history: &entry.history,
            key: entry.key.as_deref(),
            reprompt: entry.master_password_reprompt,
            favorite: entry.favorite,
            collection_ids: entry.collection_ids.as_deref(),
        },
    )? {
        db.access_token = Some(access_token);
        save_db(&db)?;
    }

    println!("{}", material.public_key);
    std::io::stdout().flush()?;
    crate::actions::sync().map_err(|e| {
        anyhow::anyhow!(
            "the key was rotated and the new public key printed above, but \
             syncing the local vault failed ({e:#}); run `rbw sync` and do \
             not run rotate again"
        )
    })
}

pub fn edit(
    name: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<()> {
    unlock()?;

    let mut db = load_db()?;
    let access_token = db.access_token.as_ref().unwrap();
    let refresh_token = db.refresh_token.as_ref().unwrap();

    let desc = format!(
        "{}{}",
        username.map_or_else(String::new, |s| format!("{s}@")),
        name
    );

    let (entry, decrypted) =
        find_entry(&db, name, username, folder, ignore_case)
            .with_context(|| format!("couldn't find entry for '{desc}'"))?;

    let (data, fields, notes, history) = match &decrypted.data {
        DecryptedData::Login { password, .. } => edit_login(
            &entry,
            password.as_deref(),
            decrypted.notes.as_deref(),
        )?,
        DecryptedData::SecureNote => {
            let data = rbw::db::EntryData::SecureNote {};

            let editor_content = decrypted.notes.map_or_else(
                || "\n".to_string(),
                |notes| format!("{notes}\n"),
            );
            let contents = rbw::edit::edit(&editor_content, HELP_NOTES)?;

            // prepend blank line to be parsed as pw by `parse_editor`
            let (_, notes) = parse_editor(&format!("\n{contents}\n"));

            let notes = notes
                .map(|notes| {
                    crate::actions::encrypt(
                        &notes,
                        entry.key.as_deref(),
                        entry.org_id.as_deref(),
                    )
                })
                .transpose()?;

            (data, entry.fields, notes, entry.history)
        }
        _ => {
            return Err(anyhow::anyhow!(
                "modifications are only supported for login and note entries"
            ));
        }
    };

    if let (Some(access_token), ()) = rbw::actions::edit(
        access_token,
        refresh_token,
        db.user_id.as_deref(),
        &rbw::api::CipherEdit {
            id: &entry.id,
            org_id: entry.org_id.as_deref(),
            name: &entry.name,
            data: &data,
            fields: &fields,
            notes: notes.as_deref(),
            folder_uuid: entry.folder_id.as_deref(),
            history: &history,
            key: entry.key.as_deref(),
            reprompt: entry.master_password_reprompt,
            favorite: entry.favorite,
            collection_ids: entry.collection_ids.as_deref(),
        },
    )? {
        db.access_token = Some(access_token);
        save_db(&db)?;
    }

    crate::actions::sync()?;
    Ok(())
}

pub fn remove(
    name: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<()> {
    unlock()?;

    let mut db = load_db()?;
    let access_token = db.access_token.as_ref().unwrap();
    let refresh_token = db.refresh_token.as_ref().unwrap();

    let desc = format!(
        "{}{}",
        username.map_or_else(String::new, |s| format!("{s}@")),
        name
    );

    let (entry, _) = find_entry(&db, name, username, folder, ignore_case)
        .with_context(|| format!("couldn't find entry for '{desc}'"))?;

    if let (Some(access_token), ()) =
        rbw::actions::remove(access_token, refresh_token, &entry.id)?
    {
        db.access_token = Some(access_token);
        save_db(&db)?;
    }

    crate::actions::sync()?;

    Ok(())
}

pub fn history(
    name: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<()> {
    unlock()?;

    let db = load_db()?;

    let desc = format!(
        "{}{}",
        username.map_or_else(String::new, |s| format!("{s}@")),
        name
    );

    let (_, decrypted) = find_entry(&db, name, username, folder, ignore_case)
        .with_context(|| format!("couldn't find entry for '{desc}'"))?;
    for history in decrypted.history {
        println!("{}: {}", history.last_used_date, history.password);
    }

    Ok(())
}

struct AgentBackend {
    db: rbw::db::Db,
}

impl AgentBackend {
    fn api<T>(
        &mut self,
        f: impl Fn(&rbw::api::Client, &str) -> rbw::error::Result<T>,
    ) -> anyhow::Result<T> {
        let access_token = self.db.access_token.as_ref().unwrap();
        let refresh_token = self.db.refresh_token.as_ref().unwrap();
        let (new_access_token, res) =
            rbw::actions::with_client(access_token, refresh_token, f)?;
        if let Some(new_access_token) = new_access_token {
            self.db.access_token = Some(new_access_token);
            save_db(&self.db)?;
        }
        Ok(res)
    }
}

impl rbw::migrate::Backend for AgentBackend {
    fn list(&mut self) -> anyhow::Result<Vec<serde_json::Value>> {
        self.api(rbw::api::Client::raw_ciphers)
    }

    fn get(&mut self, id: &str) -> anyhow::Result<serde_json::Value> {
        self.api(|client, token| client.raw_cipher(token, id))
    }

    fn put(
        &mut self,
        id: &str,
        body: &serde_json::Value,
    ) -> anyhow::Result<()> {
        let mut body = body.clone();
        body["encryptedFor"] = rbw::actions::user_id(
            self.db.user_id.as_deref(),
            self.db.access_token.as_ref().unwrap(),
        )?
        .into();
        self.api(|client, token| client.put_raw_cipher(token, id, &body))
    }

    fn download(
        &mut self,
        id: &str,
        attachment_id: &str,
    ) -> anyhow::Result<Vec<u8>> {
        self.api(|client, token| {
            client.download_attachment(token, id, attachment_id)
        })
    }

    fn upload(
        &mut self,
        id: &str,
        file_name: &str,
        key: &str,
        data: &[u8],
    ) -> anyhow::Result<()> {
        self.api(|client, token| {
            client.upload_attachment(token, id, file_name, key, data)
        })
    }

    fn delete(
        &mut self,
        id: &str,
        attachment_id: &str,
    ) -> anyhow::Result<()> {
        self.api(|client, token| {
            client.delete_attachment(token, id, attachment_id)
        })
    }

    fn label(&mut self, cipher: &serde_json::Value) -> String {
        let field =
            |name| cipher.get(name).and_then(serde_json::Value::as_str);
        field("name")
            .and_then(|name| {
                crate::actions::decrypt(
                    name,
                    field("key"),
                    field("organizationId"),
                )
                .ok()
            })
            .unwrap_or_else(|| "<undecryptable>".to_string())
    }

    fn rekey(
        &mut self,
        cipher: &serde_json::Value,
    ) -> anyhow::Result<serde_json::Value> {
        crate::actions::rekey_cipher(
            cipher
                .get("organizationId")
                .and_then(serde_json::Value::as_str),
            cipher,
        )
    }

    fn add_uri_checksums(
        &mut self,
        cipher: &serde_json::Value,
    ) -> anyhow::Result<(serde_json::Value, rbw::rekey::UriChecksums)> {
        crate::actions::add_uri_checksums(
            cipher
                .get("organizationId")
                .and_then(serde_json::Value::as_str),
            cipher,
        )
    }

    fn rewrap(
        &mut self,
        org_id: Option<&str>,
        entry_key: Option<&str>,
        values: Vec<String>,
    ) -> anyhow::Result<Vec<Option<rbw::rekey::Rewrapped>>> {
        crate::actions::rewrap(org_id, entry_key, values)
    }

    fn rewrap_file(
        &mut self,
        org_id: Option<&str>,
        entry_key: Option<&str>,
        file_key: Option<&str>,
        data: &[u8],
    ) -> anyhow::Result<Option<rbw::rekey::RewrappedFile>> {
        crate::actions::rewrap_file(org_id, entry_key, file_key, data)
    }
}

pub fn migrate_keys(dry_run: bool) -> anyhow::Result<()> {
    unlock()?;
    // the agent needs the current organization keys
    crate::actions::sync()?;

    let mut backend = AgentBackend { db: load_db()? };
    let summary = rbw::migrate::migrate_keys(
        &mut backend,
        dry_run,
        &mut std::io::stdout(),
    )?;

    if !dry_run && summary.migrated + summary.repaired > 0 {
        crate::actions::sync()?;
    }

    if summary.failed > 0 {
        return Err(anyhow::anyhow!(
            "{} entries could not be migrated",
            summary.failed
        ));
    }

    Ok(())
}

pub fn lock() -> anyhow::Result<()> {
    ensure_agent()?;
    crate::actions::lock()?;

    Ok(())
}

pub fn purge() -> anyhow::Result<()> {
    stop_agent()?;

    remove_db()?;

    Ok(())
}

pub fn stop_agent() -> anyhow::Result<()> {
    crate::actions::quit()?;

    Ok(())
}

fn ensure_agent() -> anyhow::Result<()> {
    check_config()?;
    if matches!(check_agent_version(), Ok(())) {
        return Ok(());
    }
    run_agent()?;
    check_agent_version()?;
    Ok(())
}

fn run_agent() -> anyhow::Result<()> {
    let agent_path = std::env::var_os("RBW_AGENT");
    let agent_path = agent_path
        .as_deref()
        .unwrap_or_else(|| std::ffi::OsStr::from_bytes(b"rbw-agent"));
    let status = std::process::Command::new(agent_path)
        .status()
        .context("failed to run rbw-agent")?;
    if !status.success() {
        if let Some(code) = status.code() {
            if code != 23 {
                return Err(anyhow::anyhow!(
                    "failed to run rbw-agent: {status}"
                ));
            }
        }
    }

    Ok(())
}

fn check_config() -> anyhow::Result<()> {
    rbw::config::Config::validate().map_err(|e| {
        log::error!("{MISSING_CONFIG_HELP}");
        anyhow::Error::new(e)
    })
}

fn check_agent_version() -> anyhow::Result<()> {
    let client_version = rbw::protocol::VERSION;
    let agent_version = version_or_quit()?;
    if agent_version != client_version {
        crate::actions::quit()?;
        return Err(anyhow::anyhow!(
            "client protocol version is {client_version} but agent protocol version is {agent_version}"
        ));
    }
    Ok(())
}

fn version_or_quit() -> anyhow::Result<u32> {
    crate::actions::version().inspect_err(|_| {
        let _ = crate::actions::quit();
    })
}

fn find_entry(
    db: &rbw::db::Db,
    mut needle: Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<(rbw::db::Entry, DecryptedCipher)> {
    if let Needle::Uuid(uuid, s) = needle {
        for cipher in &db.entries {
            if uuid::Uuid::parse_str(&cipher.id) == Ok(uuid) {
                return Ok((cipher.clone(), decrypt_cipher(cipher)?));
            }
        }
        needle = Needle::Name(s);
    }

    let ciphers =
        collect_search_ciphers_with(&db.entries, crate::actions::decrypt);
    let (entry, _) =
        find_entry_raw(&ciphers, &needle, username, folder, ignore_case)?;
    let decrypted_entry = decrypt_cipher(&entry)?;
    Ok((entry, decrypted_entry))
}

fn find_entry_raw(
    entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
    needle: &Needle,
    username: Option<&str>,
    folder: Option<&str>,
    ignore_case: bool,
) -> anyhow::Result<(rbw::db::Entry, DecryptedSearchCipher)> {
    let mut matches: Vec<(rbw::db::Entry, DecryptedSearchCipher)> = vec![];

    let find_matches = |strict_username, strict_folder, exact| {
        entries
            .iter()
            .filter(|&(_, decrypted_cipher)| {
                decrypted_cipher.matches(
                    needle,
                    username,
                    folder,
                    MatchFlags {
                        ignore_case,
                        strict_username,
                        strict_folder,
                        exact,
                    },
                )
            })
            .cloned()
            .collect()
    };

    for exact in [true, false] {
        matches = find_matches(true, true, exact);
        if matches.len() == 1 {
            return Ok(matches[0].clone());
        }

        let strict_folder_matches = find_matches(false, true, exact);
        let strict_username_matches = find_matches(true, false, exact);
        if strict_folder_matches.len() == 1
            && strict_username_matches.len() != 1
        {
            return Ok(strict_folder_matches[0].clone());
        } else if strict_folder_matches.len() != 1
            && strict_username_matches.len() == 1
        {
            return Ok(strict_username_matches[0].clone());
        }

        matches = find_matches(false, false, exact);
        if matches.len() == 1 {
            return Ok(matches[0].clone());
        }
    }

    if matches.is_empty() {
        Err(anyhow::anyhow!("no entry found"))
    } else {
        let entries: Vec<String> = matches
            .iter()
            .map(|(_, decrypted)| decrypted.display_name())
            .collect();
        let entries = entries.join(", ");
        Err(anyhow::anyhow!("multiple entries found: {entries}"))
    }
}

fn decrypt_field(
    name: Field,
    field: Option<&str>,
    entry_key: Option<&str>,
    org_id: Option<&str>,
) -> Option<String> {
    decrypt_field_with(
        name,
        field,
        entry_key,
        org_id,
        crate::actions::decrypt,
    )
}

fn decrypt_field_with<F>(
    name: Field,
    field: Option<&str>,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    decrypt: F,
) -> Option<String>
where
    F: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
{
    let field = field
        .as_ref()
        .map(|field| decrypt(field, entry_key, org_id))
        .transpose();
    match field {
        Ok(field) => field,
        Err(e) => {
            log::warn!("failed to decrypt {name}: {e}");
            None
        }
    }
}

fn decrypt_optional_field_with<F>(
    label: &str,
    field: Option<&str>,
    entry_key: Option<&str>,
    org_id: Option<&str>,
    decrypt: F,
) -> Option<String>
where
    F: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
{
    field.and_then(|value| match decrypt(value, entry_key, org_id) {
        Ok(decrypted) => Some(decrypted),
        Err(e) => {
            log::warn!("failed to decrypt {label}: {e}");
            None
        }
    })
}

fn decrypt_list_ciphers_with<F>(
    entries: &[rbw::db::Entry],
    fields: &[ListField],
    decrypt: F,
) -> Vec<DecryptedListCipher>
where
    F: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
{
    entries
        .iter()
        .filter_map(|entry| decrypt_list_cipher_with(entry, fields, &decrypt))
        .collect()
}

fn search_entries_with<F>(
    entries: &[rbw::db::Entry],
    term: &str,
    folder: Option<&str>,
    decrypt: F,
) -> Vec<DecryptedListCipher>
where
    F: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
{
    entries
        .iter()
        .filter_map(|entry| decrypt_search_cipher_with(entry, &decrypt))
        .filter(|entry| entry.search_match(term, folder))
        .map(std::convert::Into::into)
        .collect()
}

fn collect_search_ciphers_with<F>(
    entries: &[rbw::db::Entry],
    decrypt: F,
) -> Vec<(rbw::db::Entry, DecryptedSearchCipher)>
where
    F: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
{
    entries
        .iter()
        .filter_map(|entry| {
            decrypt_search_cipher_with(entry, &decrypt)
                .map(|decrypted| (entry.clone(), decrypted))
        })
        .collect()
}

fn decrypt_list_cipher_with<F>(
    entry: &rbw::db::Entry,
    fields: &[ListField],
    decrypt: F,
) -> Option<DecryptedListCipher>
where
    F: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
{
    let id = entry.id.clone();
    let name = if fields.contains(&ListField::Name) {
        match decrypt(
            &entry.name,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
        ) {
            Ok(name) => Some(name),
            Err(e) => {
                log::warn!("skipping undecryptable entry {}: {e}", entry.id);
                return None;
            }
        }
    } else {
        None
    };
    let user = if fields.contains(&ListField::User) {
        match &entry.data {
            rbw::db::EntryData::Login { username, .. } => decrypt_field_with(
                Field::Username,
                username.as_deref(),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                &decrypt,
            ),
            _ => None,
        }
    } else {
        None
    };
    let folder = if fields.contains(&ListField::Folder) {
        // folder name should always be decrypted with the local key because
        // folders are local to a specific user's vault, not the organization
        decrypt_optional_field_with(
            "folder name",
            entry.folder.as_deref(),
            None,
            None,
            &decrypt,
        )
    } else {
        None
    };
    let uris = if fields.contains(&ListField::Uri) {
        match &entry.data {
            rbw::db::EntryData::Login { uris, .. } => Some(
                uris.iter()
                    .filter_map(|s| {
                        decrypt_field_with(
                            Field::Uris,
                            Some(&s.uri),
                            entry.key.as_deref(),
                            entry.org_id.as_deref(),
                            &decrypt,
                        )
                    })
                    .collect(),
            ),
            _ => None,
        }
    } else {
        None
    };
    let entry_type = fields
        .contains(&ListField::EntryType)
        .then_some(match &entry.data {
            rbw::db::EntryData::Login { .. } => "Login",
            rbw::db::EntryData::Identity { .. } => "Identity",
            rbw::db::EntryData::SshKey { .. } => "SSH Key",
            rbw::db::EntryData::SecureNote => "Note",
            rbw::db::EntryData::Card { .. } => "Card",
        })
        .map(str::to_string);

    Some(DecryptedListCipher {
        id,
        name,
        user,
        folder,
        uris,
        entry_type,
    })
}

fn decrypt_search_cipher_with<F>(
    entry: &rbw::db::Entry,
    decrypt: F,
) -> Option<DecryptedSearchCipher>
where
    F: Fn(&str, Option<&str>, Option<&str>) -> anyhow::Result<String>,
{
    let id = entry.id.clone();
    let name = match decrypt(
        &entry.name,
        entry.key.as_deref(),
        entry.org_id.as_deref(),
    ) {
        Ok(name) => name,
        Err(e) => {
            log::warn!("skipping undecryptable entry {}: {e}", entry.id);
            return None;
        }
    };
    let user = match &entry.data {
        rbw::db::EntryData::Login { username, .. } => decrypt_field_with(
            Field::Username,
            username.as_deref(),
            entry.key.as_deref(),
            entry.org_id.as_deref(),
            &decrypt,
        ),
        _ => None,
    };
    // folder name should always be decrypted with the local key because
    // folders are local to a specific user's vault, not the organization
    let folder = decrypt_optional_field_with(
        "folder name",
        entry.folder.as_deref(),
        None,
        None,
        &decrypt,
    );
    let notes = decrypt_optional_field_with(
        "notes",
        entry.notes.as_deref(),
        entry.key.as_deref(),
        entry.org_id.as_deref(),
        &decrypt,
    );
    let uris = if let rbw::db::EntryData::Login { uris, .. } = &entry.data {
        uris.iter()
            .filter_map(|s| {
                decrypt_field_with(
                    Field::Uris,
                    Some(&s.uri),
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                    &decrypt,
                )
                .map(|uri| (uri, s.match_type))
            })
            .collect()
    } else {
        vec![]
    };
    let fields = entry
        .fields
        .iter()
        .filter_map(|field| {
            if field.ty == Some(rbw::api::FieldType::Hidden) {
                None
            } else {
                field.value.as_deref()
            }
        })
        .filter_map(|value| {
            decrypt_optional_field_with(
                "field",
                Some(value),
                entry.key.as_deref(),
                entry.org_id.as_deref(),
                &decrypt,
            )
        })
        .collect();
    let entry_type = (match &entry.data {
        rbw::db::EntryData::Login { .. } => "Login",
        rbw::db::EntryData::Identity { .. } => "Identity",
        rbw::db::EntryData::SshKey { .. } => "SSH Key",
        rbw::db::EntryData::SecureNote => "Note",
        rbw::db::EntryData::Card { .. } => "Card",
    })
    .to_string();

    Some(DecryptedSearchCipher {
        id,
        entry_type,
        folder,
        name,
        user,
        uris,
        fields,
        notes,
    })
}

fn decrypt_cipher(entry: &rbw::db::Entry) -> anyhow::Result<DecryptedCipher> {
    // folder name should always be decrypted with the local key because
    // folders are local to a specific user's vault, not the organization
    let folder = entry
        .folder
        .as_ref()
        .map(|folder| crate::actions::decrypt(folder, None, None))
        .transpose();
    let folder = match folder {
        Ok(folder) => folder,
        Err(e) => {
            log::warn!("failed to decrypt folder name: {e}");
            None
        }
    };
    let fields = entry
        .fields
        .iter()
        .map(|field| {
            Ok(DecryptedField {
                name: field
                    .name
                    .as_ref()
                    .map(|name| {
                        crate::actions::decrypt(
                            name,
                            entry.key.as_deref(),
                            entry.org_id.as_deref(),
                        )
                    })
                    .transpose()?,
                value: field
                    .value
                    .as_ref()
                    .map(|value| {
                        crate::actions::decrypt(
                            value,
                            entry.key.as_deref(),
                            entry.org_id.as_deref(),
                        )
                    })
                    .transpose()?,
                ty: field.ty,
            })
        })
        .collect::<anyhow::Result<_>>()?;
    let notes = entry
        .notes
        .as_ref()
        .map(|notes| {
            crate::actions::decrypt(
                notes,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
        })
        .transpose();
    let notes = match notes {
        Ok(notes) => notes,
        Err(e) => {
            log::warn!("failed to decrypt notes: {e}");
            None
        }
    };
    let history = entry
        .history
        .iter()
        .map(|history_entry| {
            Ok(DecryptedHistoryEntry {
                last_used_date: history_entry.last_used_date.clone(),
                password: crate::actions::decrypt(
                    &history_entry.password,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                )?,
            })
        })
        .collect::<anyhow::Result<_>>()?;

    let data = decrypt_entry_data(entry);

    Ok(DecryptedCipher {
        id: entry.id.clone(),
        folder,
        name: crate::actions::decrypt(
            &entry.name,
            entry.key.as_deref(),
            entry.org_id.as_deref(),
        )?,
        data,
        fields,
        notes,
        history,
    })
}

type EditResult = (
    rbw::db::EntryData,
    Vec<rbw::db::Field>,
    Option<String>,
    Vec<rbw::db::HistoryEntry>,
);

fn edit_login(
    entry: &rbw::db::Entry,
    password: Option<&str>,
    notes: Option<&str>,
) -> anyhow::Result<EditResult> {
    let mut contents = format!("{}\n", password.unwrap_or(""));
    if let Some(notes) = notes {
        write!(contents, "\n{notes}\n").unwrap();
    }

    let contents = rbw::edit::edit(&contents, HELP_PW)?;

    let (password, notes) = parse_editor(&contents);
    let password = password
        .map(|password| {
            crate::actions::encrypt(
                &password,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
        })
        .transpose()?;
    let notes = notes
        .map(|notes| {
            crate::actions::encrypt(
                &notes,
                entry.key.as_deref(),
                entry.org_id.as_deref(),
            )
        })
        .transpose()?;
    let mut history = entry.history.clone();
    let rbw::db::EntryData::Login {
        username: entry_username,
        password: entry_password,
        uris: entry_uris,
        totp: entry_totp,
    } = &entry.data
    else {
        unreachable!();
    };

    if let Some(prev_password) = entry_password.clone() {
        let new_history_entry = rbw::db::HistoryEntry {
            last_used_date: rbw::timestamp::format_rfc3339(
                std::time::SystemTime::now(),
            )?,
            password: prev_password,
        };
        history.insert(0, new_history_entry);
    }

    let data = rbw::db::EntryData::Login {
        username: entry_username.clone(),
        password,
        uris: fill_uri_checksums_with(
            entry_uris,
            |value| {
                crate::actions::decrypt(
                    value,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                )
            },
            |plaintext| {
                crate::actions::encrypt(
                    plaintext,
                    entry.key.as_deref(),
                    entry.org_id.as_deref(),
                )
            },
        )?,
        totp: entry_totp.clone(),
    };
    Ok((data, entry.fields.clone(), notes, history))
}

/// Encrypts new URIs, each with the checksum official clients require.
fn encrypt_uris_with(
    uris: &[(String, Option<rbw::api::UriMatchType>)],
    mut encrypt: impl FnMut(&str) -> anyhow::Result<String>,
) -> anyhow::Result<Vec<rbw::db::Uri>> {
    uris.iter()
        .map(|(uri, match_type)| {
            Ok(rbw::db::Uri {
                uri: encrypt(uri)?,
                match_type: *match_type,
                checksum: Some(encrypt(&rbw::rekey::uri_checksum(
                    uri.as_bytes(),
                ))?),
            })
        })
        .collect()
}

/// Adds the checksums existing URIs lack. Present ones are kept, even wrong
/// ones, which are only reported.
fn fill_uri_checksums_with(
    uris: &[rbw::db::Uri],
    mut decrypt: impl FnMut(&str) -> anyhow::Result<String>,
    mut encrypt: impl FnMut(&str) -> anyhow::Result<String>,
) -> anyhow::Result<Vec<rbw::db::Uri>> {
    uris.iter()
        .map(|uri| {
            let mut uri = uri.clone();
            let expected =
                rbw::rekey::uri_checksum(decrypt(&uri.uri)?.as_bytes());
            match &uri.checksum {
                Some(checksum) if !checksum.is_empty() => {
                    if decrypt(checksum).ok() != Some(expected) {
                        log::warn!(
                            "a URI checksum does not match, left unchanged"
                        );
                    }
                }
                _ => uri.checksum = Some(encrypt(&expected)?),
            }
            Ok(uri)
        })
        .collect()
}

fn decrypt_entry_data(entry: &rbw::db::Entry) -> DecryptedData {
    let key = entry.key.as_deref();
    let org_id = entry.org_id.as_deref();
    match &entry.data {
        rbw::db::EntryData::Login {
            username,
            password,
            totp,
            uris,
        } => DecryptedData::Login {
            username: decrypt_field(
                Field::Username,
                username.as_deref(),
                key,
                org_id,
            ),
            password: decrypt_field(
                Field::Password,
                password.as_deref(),
                key,
                org_id,
            ),
            totp: decrypt_field(Field::Totp, totp.as_deref(), key, org_id),
            uris: uris
                .iter()
                .map(|s| {
                    decrypt_field(Field::Uris, Some(&s.uri), key, org_id).map(
                        |uri| DecryptedUri {
                            uri,
                            match_type: s.match_type,
                        },
                    )
                })
                .collect(),
        },
        rbw::db::EntryData::Card {
            cardholder_name,
            number,
            brand,
            exp_month,
            exp_year,
            code,
        } => DecryptedData::Card {
            cardholder_name: decrypt_field(
                Field::Cardholder,
                cardholder_name.as_deref(),
                key,
                org_id,
            ),
            number: decrypt_field(
                Field::CardNumber,
                number.as_deref(),
                key,
                org_id,
            ),
            brand: decrypt_field(Field::Brand, brand.as_deref(), key, org_id),
            exp_month: decrypt_field(
                Field::ExpMonth,
                exp_month.as_deref(),
                key,
                org_id,
            ),
            exp_year: decrypt_field(
                Field::ExpYear,
                exp_year.as_deref(),
                key,
                org_id,
            ),
            code: decrypt_field(Field::Cvv, code.as_deref(), key, org_id),
        },
        rbw::db::EntryData::Identity { .. } => decrypt_identity_data(entry),
        rbw::db::EntryData::SecureNote => DecryptedData::SecureNote {},
        rbw::db::EntryData::SshKey {
            public_key,
            fingerprint,
            private_key,
        } => DecryptedData::SshKey {
            public_key: decrypt_field(
                Field::PublicKey,
                public_key.as_deref(),
                key,
                org_id,
            ),
            fingerprint: decrypt_field(
                Field::Fingerprint,
                fingerprint.as_deref(),
                key,
                org_id,
            ),
            private_key: decrypt_field(
                Field::PrivateKey,
                private_key.as_deref(),
                key,
                org_id,
            ),
        },
    }
}

fn decrypt_identity_data(entry: &rbw::db::Entry) -> DecryptedData {
    let rbw::db::EntryData::Identity {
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
    } = &entry.data
    else {
        unreachable!();
    };
    let key = entry.key.as_deref();
    let org_id = entry.org_id.as_deref();
    DecryptedData::Identity {
        title: decrypt_field(Field::Title, title.as_deref(), key, org_id),
        first_name: decrypt_field(
            Field::FirstName,
            first_name.as_deref(),
            key,
            org_id,
        ),
        middle_name: decrypt_field(
            Field::MiddleName,
            middle_name.as_deref(),
            key,
            org_id,
        ),
        last_name: decrypt_field(
            Field::LastName,
            last_name.as_deref(),
            key,
            org_id,
        ),
        address1: decrypt_field(
            Field::Address1,
            address1.as_deref(),
            key,
            org_id,
        ),
        address2: decrypt_field(
            Field::Address2,
            address2.as_deref(),
            key,
            org_id,
        ),
        address3: decrypt_field(
            Field::Address3,
            address3.as_deref(),
            key,
            org_id,
        ),
        city: decrypt_field(Field::City, city.as_deref(), key, org_id),
        state: decrypt_field(Field::State, state.as_deref(), key, org_id),
        postal_code: decrypt_field(
            Field::PostalCode,
            postal_code.as_deref(),
            key,
            org_id,
        ),
        country: decrypt_field(
            Field::Country,
            country.as_deref(),
            key,
            org_id,
        ),
        phone: decrypt_field(Field::Phone, phone.as_deref(), key, org_id),
        email: decrypt_field(Field::Email, email.as_deref(), key, org_id),
        ssn: decrypt_field(Field::Ssn, ssn.as_deref(), key, org_id),
        license_number: decrypt_field(
            Field::License,
            license_number.as_deref(),
            key,
            org_id,
        ),
        passport_number: decrypt_field(
            Field::Passport,
            passport_number.as_deref(),
            key,
            org_id,
        ),
        username: decrypt_field(
            Field::Username,
            username.as_deref(),
            key,
            org_id,
        ),
    }
}

fn parse_editor(contents: &str) -> (Option<String>, Option<String>) {
    let mut lines = contents.lines();

    let password = lines.next().map(std::string::ToString::to_string);

    let mut notes: String = lines
        .skip_while(|line| line.is_empty())
        .filter(|line| !line.starts_with('#'))
        .fold(String::new(), |mut notes, line| {
            notes.push_str(line);
            notes.push('\n');
            notes
        });
    while notes.ends_with('\n') {
        notes.pop();
    }
    let notes = if notes.is_empty() { None } else { Some(notes) };

    (password, notes)
}

fn load_db() -> anyhow::Result<rbw::db::Db> {
    let config = rbw::config::Config::load()?;
    config.email.as_ref().map_or_else(
        || Err(anyhow::anyhow!("failed to find email address in config")),
        |email| {
            rbw::db::Db::load(&config.server_name(), email)
                .map_err(anyhow::Error::new)
        },
    )
}

fn save_db(db: &rbw::db::Db) -> anyhow::Result<()> {
    let config = rbw::config::Config::load()?;
    config.email.as_ref().map_or_else(
        || Err(anyhow::anyhow!("failed to find email address in config")),
        |email| {
            db.save(&config.server_name(), email)
                .map_err(anyhow::Error::new)
        },
    )
}

fn remove_db() -> anyhow::Result<()> {
    let config = rbw::config::Config::load()?;
    config.email.as_ref().map_or_else(
        || Err(anyhow::anyhow!("failed to find email address in config")),
        |email| {
            rbw::db::Db::remove(&config.server_name(), email)
                .map_err(anyhow::Error::new)
        },
    )
}

struct TotpParams {
    secret: Vec<u8>,
    algorithm: String,
    digits: usize,
    period: u64,
}

fn decode_totp_secret(secret: &str) -> anyhow::Result<Vec<u8>> {
    let secret = secret.trim().replace(' ', "");
    let alphabets = [
        base32::Alphabet::Rfc4648 { padding: false },
        base32::Alphabet::Rfc4648 { padding: true },
        base32::Alphabet::Rfc4648Lower { padding: false },
        base32::Alphabet::Rfc4648Lower { padding: true },
    ];
    for alphabet in alphabets {
        if let Some(secret) = base32::decode(alphabet, &secret) {
            return Ok(secret);
        }
    }
    Err(anyhow::anyhow!("totp secret was not valid base32"))
}

fn parse_totp_secret(secret: &str) -> anyhow::Result<TotpParams> {
    if let Ok(u) = url::Url::parse(secret) {
        match u.scheme() {
            "otpauth" => {
                if u.host_str() != Some("totp") {
                    return Err(anyhow::anyhow!(
                        "totp secret url must have totp host"
                    ));
                }

                let query: std::collections::HashMap<_, _> =
                    u.query_pairs().collect();

                let secret = decode_totp_secret(
                    query.get("secret").ok_or_else(|| {
                        anyhow::anyhow!("totp secret url must have secret")
                    })?,
                )?;
                let algorithm = query.get("algorithm").map_or_else(
                    || String::from("SHA1"),
                    std::string::ToString::to_string,
                );
                let digits = match query.get("digits") {
                    Some(dig) => dig
                        .parse::<usize>()
                        .map_err(|_| anyhow::anyhow!("digits parameter in totp url must be a valid integer."))?,
                    None => 6,
                };
                let period = match query.get("period") {
                    Some(dig) => {
                        dig.parse::<u64>().map_err(|_| anyhow::anyhow!("period parameter in totp url must be a valid integer."))?
                    }
                    None => TOTP_DEFAULT_STEP,
                };

                Ok(TotpParams {
                    secret,
                    algorithm,
                    digits,
                    period,
                })
            }
            "steam" => {
                let steam_secret = u.host_str().unwrap();

                Ok(TotpParams {
                    secret: decode_totp_secret(steam_secret)?,
                    algorithm: String::from("STEAM"),
                    digits: 5,
                    period: TOTP_DEFAULT_STEP,
                })
            }
            _ => Err(anyhow::anyhow!(
                "totp secret url must have 'otpauth' or 'steam' scheme"
            )),
        }
    } else {
        Ok(TotpParams {
            secret: decode_totp_secret(secret)?,
            algorithm: String::from("SHA1"),
            digits: 6,
            period: TOTP_DEFAULT_STEP,
        })
    }
}

// This function exists for the sake of making the generate_totp function less
// densely packed and more readable
fn generate_totp_algorithm_type(
    alg: &str,
) -> anyhow::Result<totp_rs::Algorithm> {
    match alg {
        "SHA1" => Ok(totp_rs::Algorithm::SHA1),
        "SHA256" => Ok(totp_rs::Algorithm::SHA256),
        "SHA512" => Ok(totp_rs::Algorithm::SHA512),
        "STEAM" => Ok(totp_rs::Algorithm::Steam),
        _ => Err(anyhow::anyhow!(format!("{alg} is not a valid algorithm"))),
    }
}

fn generate_totp(secret: &str) -> anyhow::Result<String> {
    let totp_params = parse_totp_secret(secret)?;
    let alg = totp_params.algorithm.as_str();

    match alg {
        "SHA1" | "SHA256" | "SHA512" => Ok(totp_rs::Builder::new()
            .with_algorithm(generate_totp_algorithm_type(alg)?)
            .with_digits(u8::try_from(totp_params.digits)?)
            .with_skew(1)
            .with_step_duration(totp_params.period)
            .with_secret(totp_params.secret)
            .build_noncompliant()
            .generate_current()
            .to_string()),
        "STEAM" => Ok(totp_rs::Builder::new_steam()
            .with_secret(totp_params.secret)
            .build_noncompliant()
            .generate_current()
            .to_string()),
        _ => Err(anyhow::anyhow!(format!(
            "{alg} is not a valid totp algorithm"
        ))),
    }
}

fn display_field(name: &str, field: Option<&str>, clipboard: bool) -> bool {
    field.map_or_else(
        || false,
        |field| val_display_or_store(clipboard, &format!("{name}: {field}")),
    )
}

#[cfg(test)]
#[allow(clippy::too_many_lines)]
mod test {
    use super::*;

    #[test]
    fn test_edit_keeps_uri_checksums_and_fills_missing_ones() {
        let encrypt = |s: &str| Ok(format!("enc:{s}"));
        let decrypt = |s: &str| {
            s.strip_prefix("enc:")
                .map(str::to_string)
                .ok_or_else(|| anyhow::anyhow!("undecryptable"))
        };
        let new = super::encrypt_uris_with(
            &[("https://a.invalid".to_string(), None)],
            encrypt,
        )
        .unwrap();
        let good = rbw::rekey::uri_checksum(b"https://a.invalid");
        assert_eq!(new[0].checksum, Some(format!("enc:{good}")));

        let uri = |checksum: Option<&str>| rbw::db::Uri {
            uri: "enc:https://a.invalid".to_string(),
            match_type: None,
            checksum: checksum.map(str::to_string),
        };
        let filled = super::fill_uri_checksums_with(
            &[new[0].clone(), uri(None), uri(Some("enc:wrong"))],
            decrypt,
            encrypt,
        )
        .unwrap();
        assert_eq!(filled[0], new[0]);
        assert_eq!(filled[1], new[0]);
        assert_eq!(filled[2], uri(Some("enc:wrong")));
    }

    #[test]
    fn test_find_entry() {
        let entries = &[
            make_entry("github", Some("foo"), None, &[]),
            make_entry("gitlab", Some("foo"), None, &[]),
            make_entry("gitlab", Some("bar"), None, &[]),
            make_entry("gitter", Some("baz"), None, &[]),
            make_entry("git", Some("foo"), None, &[]),
            make_entry("bitwarden", None, None, &[]),
            make_entry("github", Some("foo"), Some("websites"), &[]),
            make_entry("github", Some("foo"), Some("ssh"), &[]),
            make_entry("github", Some("root"), Some("ssh"), &[]),
            make_entry("codeberg", Some("foo"), None, &[]),
            make_entry("codeberg", None, None, &[]),
            make_entry("1password", Some("foo"), None, &[]),
            make_entry("1password", None, Some("foo"), &[]),
        ];

        assert!(
            one_match(entries, "github", Some("foo"), None, 0, false),
            "foo@github"
        );
        assert!(
            one_match(entries, "GITHUB", Some("foo"), None, 0, true),
            "foo@GITHUB"
        );
        assert!(one_match(entries, "github", None, None, 0, false), "github");
        assert!(one_match(entries, "GITHUB", None, None, 0, true), "GITHUB");
        assert!(
            one_match(entries, "gitlab", Some("foo"), None, 1, false),
            "foo@gitlab"
        );
        assert!(
            one_match(entries, "GITLAB", Some("foo"), None, 1, true),
            "foo@GITLAB"
        );
        assert!(
            one_match(entries, "git", Some("bar"), None, 2, false),
            "bar@git"
        );
        assert!(
            one_match(entries, "GIT", Some("bar"), None, 2, true),
            "bar@GIT"
        );
        assert!(
            one_match(entries, "gitter", Some("ba"), None, 3, false),
            "ba@gitter"
        );
        assert!(
            one_match(entries, "GITTER", Some("ba"), None, 3, true),
            "ba@GITTER"
        );
        assert!(
            one_match(entries, "git", Some("foo"), None, 4, false),
            "foo@git"
        );
        assert!(
            one_match(entries, "GIT", Some("foo"), None, 4, true),
            "foo@GIT"
        );
        assert!(one_match(entries, "git", None, None, 4, false), "git");
        assert!(one_match(entries, "GIT", None, None, 4, true), "GIT");
        assert!(
            one_match(entries, "bitwarden", None, None, 5, false),
            "bitwarden"
        );
        assert!(
            one_match(entries, "BITWARDEN", None, None, 5, true),
            "BITWARDEN"
        );
        assert!(
            one_match(
                entries,
                "github",
                Some("foo"),
                Some("websites"),
                6,
                false
            ),
            "websites/foo@github"
        );
        assert!(
            one_match(
                entries,
                "GITHUB",
                Some("foo"),
                Some("websites"),
                6,
                true
            ),
            "websites/foo@GITHUB"
        );
        assert!(
            one_match(entries, "github", Some("foo"), Some("ssh"), 7, false),
            "ssh/foo@github"
        );
        assert!(
            one_match(entries, "GITHUB", Some("foo"), Some("ssh"), 7, true),
            "ssh/foo@GITHUB"
        );
        assert!(
            one_match(entries, "github", Some("root"), None, 8, false),
            "ssh/root@github"
        );
        assert!(
            one_match(entries, "GITHUB", Some("root"), None, 8, true),
            "ssh/root@GITHUB"
        );

        assert!(
            no_matches(entries, "gitlab", Some("baz"), None, false),
            "baz@gitlab"
        );
        assert!(
            no_matches(entries, "GITLAB", Some("baz"), None, true),
            "baz@"
        );
        assert!(
            no_matches(entries, "bitbucket", Some("foo"), None, false),
            "foo@bitbucket"
        );
        assert!(
            no_matches(entries, "BITBUCKET", Some("foo"), None, true),
            "foo@BITBUCKET"
        );
        assert!(
            no_matches(entries, "github", Some("foo"), Some("bar"), false),
            "bar/foo@github"
        );
        assert!(
            no_matches(entries, "GITHUB", Some("foo"), Some("bar"), true),
            "bar/foo@"
        );
        assert!(
            no_matches(entries, "gitlab", Some("foo"), Some("bar"), false),
            "bar/foo@gitlab"
        );
        assert!(
            no_matches(entries, "GITLAB", Some("foo"), Some("bar"), true),
            "bar/foo@GITLAB"
        );

        assert!(many_matches(entries, "gitlab", None, None, false), "gitlab");
        assert!(many_matches(entries, "gitlab", None, None, true), "GITLAB");
        assert!(
            many_matches(entries, "gi", Some("foo"), None, false),
            "foo@gi"
        );
        assert!(
            many_matches(entries, "GI", Some("foo"), None, true),
            "foo@GI"
        );
        assert!(
            many_matches(entries, "git", Some("ba"), None, false),
            "ba@git"
        );
        assert!(
            many_matches(entries, "GIT", Some("ba"), None, true),
            "ba@GIT"
        );
        assert!(
            many_matches(entries, "github", Some("foo"), Some("s"), false),
            "s/foo@github"
        );
        assert!(
            many_matches(entries, "GITHUB", Some("foo"), Some("s"), true),
            "s/foo@GITHUB"
        );

        assert!(
            one_match(entries, "codeberg", Some("foo"), None, 9, false),
            "foo@codeberg"
        );
        assert!(
            one_match(entries, "codeberg", None, None, 10, false),
            "codeberg"
        );
        assert!(
            no_matches(entries, "codeberg", Some("bar"), None, false),
            "bar@codeberg"
        );

        assert!(
            many_matches(entries, "1password", None, None, false),
            "1password"
        );
    }

    #[test]
    fn test_find_by_uuid() {
        let entries = &[
            make_entry("github", Some("foo"), None, &[]),
            make_entry("gitlab", Some("foo"), None, &[]),
            make_entry("gitlab", Some("bar"), None, &[]),
            make_entry(
                "12345678-1234-1234-1234-1234567890ab",
                None,
                None,
                &[],
            ),
            make_entry(
                "12345678-1234-1234-1234-1234567890AC",
                None,
                None,
                &[],
            ),
            make_entry("123456781234123412341234567890AD", None, None, &[]),
        ];

        assert!(
            one_match(entries, &entries[0].0.id, None, None, 0, false),
            "foo@github"
        );
        assert!(
            one_match(entries, &entries[1].0.id, None, None, 1, false),
            "foo@gitlab"
        );
        assert!(
            one_match(entries, &entries[2].0.id, None, None, 2, false),
            "bar@gitlab"
        );

        assert!(
            one_match(
                entries,
                &entries[0].0.id.to_uppercase(),
                None,
                None,
                0,
                false
            ),
            "foo@github"
        );
        assert!(
            one_match(
                entries,
                &entries[0].0.id.to_lowercase(),
                None,
                None,
                0,
                false
            ),
            "foo@github"
        );

        assert!(one_match(entries, &entries[3].0.id, None, None, 3, false));
        assert!(one_match(
            entries,
            "12345678-1234-1234-1234-1234567890ab",
            None,
            None,
            3,
            false
        ));
        assert!(no_matches(
            entries,
            "12345678-1234-1234-1234-1234567890AB",
            None,
            None,
            false
        ));
        assert!(one_match(
            entries,
            "12345678-1234-1234-1234-1234567890AB",
            None,
            None,
            3,
            true
        ));
        assert!(one_match(entries, &entries[4].0.id, None, None, 4, false));
        assert!(one_match(
            entries,
            "12345678-1234-1234-1234-1234567890AC",
            None,
            None,
            4,
            false
        ));
        assert!(one_match(entries, &entries[5].0.id, None, None, 5, false));
        assert!(one_match(
            entries,
            "123456781234123412341234567890AD",
            None,
            None,
            5,
            false
        ));
    }

    #[test]
    fn test_find_by_url_default() {
        let entries = &[
            make_entry("one", None, None, &[("https://one.com/", None)]),
            make_entry("two", None, None, &[("https://two.com/login", None)]),
            make_entry(
                "three",
                None,
                None,
                &[("https://login.three.com/", None)],
            ),
            make_entry("four", None, None, &[("four.com", None)]),
            make_entry(
                "five",
                None,
                None,
                &[("https://five.com:8080/", None)],
            ),
            make_entry("six", None, None, &[("six.com:8080", None)]),
            make_entry("seven", None, None, &[("192.168.0.128:8080", None)]),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            one_match(
                entries,
                "https://login.one.com/",
                None,
                None,
                0,
                false
            ),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/other-page",
                None,
                None,
                1,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );

        assert!(
            one_match(entries, "https://four.com/", None, None, 3, false),
            "four"
        );

        assert!(
            one_match(
                entries,
                "https://five.com:8080/",
                None,
                None,
                4,
                false
            ),
            "five"
        );
        assert!(
            no_matches(entries, "https://five.com/", None, None, false),
            "five"
        );

        assert!(
            one_match(entries, "https://six.com:8080/", None, None, 5, false),
            "six"
        );
        assert!(
            no_matches(entries, "https://six.com/", None, None, false),
            "six"
        );
        assert!(
            one_match(
                entries,
                "https://192.168.0.128:8080/",
                None,
                None,
                6,
                false
            ),
            "seven"
        );
        assert!(
            no_matches(entries, "https://192.168.0.128/", None, None, false),
            "seven"
        );
    }

    #[test]
    fn test_find_by_url_domain() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[("https://one.com/", Some(rbw::api::UriMatchType::Domain))],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
            make_entry(
                "four",
                None,
                None,
                &[("four.com", Some(rbw::api::UriMatchType::Domain))],
            ),
            make_entry(
                "five",
                None,
                None,
                &[(
                    "https://five.com:8080/",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
            make_entry(
                "six",
                None,
                None,
                &[("six.com:8080", Some(rbw::api::UriMatchType::Domain))],
            ),
            make_entry(
                "seven",
                None,
                None,
                &[(
                    "192.168.0.128:8080",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            one_match(
                entries,
                "https://login.one.com/",
                None,
                None,
                0,
                false
            ),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/other-page",
                None,
                None,
                1,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );

        assert!(
            one_match(entries, "https://four.com/", None, None, 3, false),
            "four"
        );

        assert!(
            one_match(
                entries,
                "https://five.com:8080/",
                None,
                None,
                4,
                false
            ),
            "five"
        );
        assert!(
            no_matches(entries, "https://five.com/", None, None, false),
            "five"
        );

        assert!(
            one_match(entries, "https://six.com:8080/", None, None, 5, false),
            "six"
        );
        assert!(
            no_matches(entries, "https://six.com/", None, None, false),
            "six"
        );
        assert!(
            one_match(
                entries,
                "https://192.168.0.128:8080/",
                None,
                None,
                6,
                false
            ),
            "seven"
        );
        assert!(
            no_matches(entries, "https://192.168.0.128/", None, None, false),
            "seven"
        );
    }

    #[test]
    fn test_find_by_url_host() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[("https://one.com/", Some(rbw::api::UriMatchType::Host))],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Host),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::Host),
                )],
            ),
            make_entry(
                "four",
                None,
                None,
                &[("four.com", Some(rbw::api::UriMatchType::Host))],
            ),
            make_entry(
                "five",
                None,
                None,
                &[(
                    "https://five.com:8080/",
                    Some(rbw::api::UriMatchType::Host),
                )],
            ),
            make_entry(
                "six",
                None,
                None,
                &[("six.com:8080", Some(rbw::api::UriMatchType::Host))],
            ),
            make_entry(
                "seven",
                None,
                None,
                &[("192.168.0.128:8080", Some(rbw::api::UriMatchType::Host))],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/other-page",
                None,
                None,
                1,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );

        assert!(
            one_match(entries, "https://four.com/", None, None, 3, false),
            "four"
        );

        assert!(
            one_match(
                entries,
                "https://five.com:8080/",
                None,
                None,
                4,
                false
            ),
            "five"
        );
        assert!(
            no_matches(entries, "https://five.com/", None, None, false),
            "five"
        );

        assert!(
            one_match(entries, "https://six.com:8080/", None, None, 5, false),
            "six"
        );
        assert!(
            no_matches(entries, "https://six.com/", None, None, false),
            "six"
        );
        assert!(
            one_match(
                entries,
                "https://192.168.0.128:8080/",
                None,
                None,
                6,
                false
            ),
            "seven"
        );
        assert!(
            no_matches(entries, "https://192.168.0.128/", None, None, false),
            "seven"
        );
    }

    #[test]
    fn test_find_by_url_starts_with() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[(
                    "https://one.com/",
                    Some(rbw::api::UriMatchType::StartsWith),
                )],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::StartsWith),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::StartsWith),
                )],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/login", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/login/sso",
                None,
                None,
                1,
                false
            ),
            "two"
        );
        assert!(
            no_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/other-page",
                None,
                None,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );
    }

    #[test]
    fn test_find_by_url_exact() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[("https://one.com/", Some(rbw::api::UriMatchType::Exact))],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Exact),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::Exact),
                )],
            ),
            make_entry(
                "four",
                None,
                None,
                &[("https://four.com", Some(rbw::api::UriMatchType::Exact))],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com", None, None, 0, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://one.com/foo", None, None, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/login", None, None, 1, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/login/sso",
                None,
                None,
                false
            ),
            "two"
        );
        assert!(
            no_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/other-page",
                None,
                None,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );
        assert!(
            one_match(entries, "https://four.com/", None, None, 3, false),
            "four"
        );
        assert!(
            one_match(entries, "https://four.com", None, None, 3, false),
            "four"
        );
        assert!(
            no_matches(entries, "https://four.com/foo", None, None, false),
            "four"
        );
    }

    #[test]
    fn test_find_by_url_regex() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[(
                    r"^https://one\.com/$",
                    Some(rbw::api::UriMatchType::RegularExpression),
                )],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    r"^https://two\.com/(login|start)",
                    Some(rbw::api::UriMatchType::RegularExpression),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    r"^https://(login\.)?three\.com/$",
                    Some(rbw::api::UriMatchType::RegularExpression),
                )],
            ),
        ];

        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            one_match(entries, "https://one.com:443/", None, None, 0, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            one_match(entries, "https://two.com/login", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(entries, "https://two.com/start", None, None, 1, false),
            "two"
        );
        assert!(
            one_match(
                entries,
                "https://two.com/login/sso",
                None,
                None,
                1,
                false
            ),
            "two"
        );
        assert!(
            no_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/other-page",
                None,
                None,
                false
            ),
            "two"
        );

        assert!(
            one_match(
                entries,
                "https://login.three.com/",
                None,
                None,
                2,
                false
            ),
            "three"
        );
        assert!(
            one_match(entries, "https://three.com/", None, None, 2, false),
            "three"
        );
        assert!(
            no_matches(entries, "https://www.three.com/", None, None, false),
            "three"
        );
    }

    #[test]
    fn test_find_by_url_never() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[("https://one.com/", Some(rbw::api::UriMatchType::Never))],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Never),
                )],
            ),
            make_entry(
                "three",
                None,
                None,
                &[(
                    "https://login.three.com/",
                    Some(rbw::api::UriMatchType::Never),
                )],
            ),
            make_entry(
                "four",
                None,
                None,
                &[("four.com", Some(rbw::api::UriMatchType::Never))],
            ),
            make_entry(
                "five",
                None,
                None,
                &[(
                    "https://five.com:8080/",
                    Some(rbw::api::UriMatchType::Never),
                )],
            ),
            make_entry(
                "six",
                None,
                None,
                &[("six.com:8080", Some(rbw::api::UriMatchType::Never))],
            ),
        ];

        assert!(
            no_matches(entries, "https://one.com/", None, None, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://login.one.com/", None, None, false),
            "one"
        );
        assert!(
            no_matches(entries, "https://one.com:443/", None, None, false),
            "one"
        );
        assert!(no_matches(entries, "one.com", None, None, false), "one");
        assert!(no_matches(entries, "https", None, None, false), "one");
        assert!(no_matches(entries, "com", None, None, false), "one");
        assert!(
            no_matches(entries, "https://com/", None, None, false),
            "one"
        );

        assert!(
            no_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
        assert!(
            no_matches(
                entries,
                "https://two.com/other-page",
                None,
                None,
                false
            ),
            "two"
        );

        assert!(
            no_matches(
                entries,
                "https://login.three.com/",
                None,
                None,
                false
            ),
            "three"
        );
        assert!(
            no_matches(entries, "https://three.com/", None, None, false),
            "three"
        );

        assert!(
            no_matches(entries, "https://four.com/", None, None, false),
            "four"
        );

        assert!(
            no_matches(entries, "https://five.com:8080/", None, None, false),
            "five"
        );
        assert!(
            no_matches(entries, "https://five.com/", None, None, false),
            "five"
        );

        assert!(
            no_matches(entries, "https://six.com:8080/", None, None, false),
            "six"
        );
        assert!(
            no_matches(entries, "https://six.com/", None, None, false),
            "six"
        );
    }

    #[test]
    fn test_find_with_multiple_urls() {
        let entries = &[
            make_entry(
                "one",
                None,
                None,
                &[
                    (
                        "https://one.com/",
                        Some(rbw::api::UriMatchType::Domain),
                    ),
                    (
                        "https://two.com/",
                        Some(rbw::api::UriMatchType::Domain),
                    ),
                ],
            ),
            make_entry(
                "two",
                None,
                None,
                &[(
                    "https://two.com/login",
                    Some(rbw::api::UriMatchType::Domain),
                )],
            ),
        ];

        assert!(
            no_matches(entries, "https://zero.com/", None, None, false),
            "zero"
        );
        assert!(
            one_match(entries, "https://one.com/", None, None, 0, false),
            "one"
        );
        assert!(
            many_matches(entries, "https://two.com/", None, None, false),
            "two"
        );
    }

    #[test]
    fn test_decode_totp_secret() {
        let decoded = decode_totp_secret("NBSW Y3DP EB3W 64TM MQQQ").unwrap();
        let want = b"hello world!".to_vec();
        assert!(decoded == want, "strips spaces");
    }

    #[track_caller]
    fn one_match(
        entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
        needle: &str,
        username: Option<&str>,
        folder: Option<&str>,
        idx: usize,
        ignore_case: bool,
    ) -> bool {
        entries_eq(
            &find_entry_raw(
                entries,
                &parse_needle(needle).unwrap(),
                username,
                folder,
                ignore_case,
            )
            .unwrap(),
            &entries[idx],
        )
    }

    #[track_caller]
    fn no_matches(
        entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
        needle: &str,
        username: Option<&str>,
        folder: Option<&str>,
        ignore_case: bool,
    ) -> bool {
        let res = find_entry_raw(
            entries,
            &parse_needle(needle).unwrap(),
            username,
            folder,
            ignore_case,
        );
        if let Err(e) = res {
            format!("{e}").contains("no entry found")
        } else {
            false
        }
    }

    #[track_caller]
    fn many_matches(
        entries: &[(rbw::db::Entry, DecryptedSearchCipher)],
        needle: &str,
        username: Option<&str>,
        folder: Option<&str>,
        ignore_case: bool,
    ) -> bool {
        let res = find_entry_raw(
            entries,
            &parse_needle(needle).unwrap(),
            username,
            folder,
            ignore_case,
        );
        if let Err(e) = res {
            format!("{e}").contains("multiple entries found")
        } else {
            false
        }
    }

    #[track_caller]
    fn entries_eq(
        a: &(rbw::db::Entry, DecryptedSearchCipher),
        b: &(rbw::db::Entry, DecryptedSearchCipher),
    ) -> bool {
        a.0 == b.0 && a.1 == b.1
    }

    fn make_entry(
        name: &str,
        username: Option<&str>,
        folder: Option<&str>,
        uris: &[(&str, Option<rbw::api::UriMatchType>)],
    ) -> (rbw::db::Entry, DecryptedSearchCipher) {
        let id = uuid::Uuid::new_v4();
        (
            rbw::db::Entry {
                id: id.to_string(),
                org_id: None,
                folder: folder.map(|_| "encrypted folder name".to_string()),
                folder_id: None,
                name: "this is the encrypted name".to_string(),
                data: rbw::db::EntryData::Login {
                    username: username.map(|_| {
                        "this is the encrypted username".to_string()
                    }),
                    password: None,
                    uris: uris
                        .iter()
                        .map(|(_, match_type)| rbw::db::Uri {
                            checksum: None,
                            uri: "this is the encrypted uri".to_string(),
                            match_type: *match_type,
                        })
                        .collect(),
                    totp: None,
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
            },
            DecryptedSearchCipher {
                id: id.to_string(),
                entry_type: "Login".to_string(),
                folder: folder.map(std::string::ToString::to_string),
                name: name.to_string(),
                user: username.map(std::string::ToString::to_string),
                uris: uris
                    .iter()
                    .map(|(uri, match_type)| {
                        ((*uri).to_string(), *match_type)
                    })
                    .collect(),
                fields: vec![],
                notes: None,
            },
        )
    }

    fn mock_decrypt(
        value: &str,
        _entry_key: Option<&str>,
        _org_id: Option<&str>,
    ) -> anyhow::Result<String> {
        value.strip_prefix("ok:").map_or_else(
            || Err(anyhow::anyhow!("failed to decrypt: {value}")),
            |plain| Ok(plain.to_string()),
        )
    }

    fn make_raw_entry(
        id: &str,
        name: &str,
        folder: Option<&str>,
        fields: Vec<(&str, Option<&str>)>,
    ) -> rbw::db::Entry {
        rbw::db::Entry {
            id: id.to_string(),
            org_id: None,
            folder: folder.map(str::to_string),
            folder_id: None,
            name: name.to_string(),
            data: rbw::db::EntryData::Login {
                username: Some("ok:alice".to_string()),
                password: None,
                uris: vec![],
                totp: None,
            },
            fields: fields
                .into_iter()
                .map(|(n, v)| rbw::db::Field {
                    name: Some(n.to_string()),
                    value: v.map(str::to_string),
                    ty: Some(rbw::api::FieldType::Text),
                    linked_id: None,
                })
                .collect(),
            notes: None,
            history: vec![],
            key: None,
            master_password_reprompt: rbw::api::CipherRepromptType::None,
            favorite: None,
            collection_ids: None,
            creation_date: None,
            revision_date: None,
        }
    }

    #[test]
    fn test_list_skips_undecryptable_entry_and_falls_back_on_folder() {
        let entries = vec![
            make_raw_entry("id-1", "ok:first", Some("ok:work"), vec![]),
            make_raw_entry("id-2", "bad:broken", Some("ok:work"), vec![]),
            make_raw_entry("id-3", "ok:third", Some("bad:folder"), vec![]),
        ];

        let listed = decrypt_list_ciphers_with(
            &entries,
            &[ListField::Id, ListField::Name, ListField::Folder],
            mock_decrypt,
        );
        assert_eq!(listed.len(), 2);
        assert_eq!(listed[0].id, "id-1");
        assert_eq!(listed[0].name.as_deref(), Some("first"));
        assert_eq!(listed[0].folder.as_deref(), Some("work"));
        assert_eq!(listed[1].id, "id-3");
        assert_eq!(listed[1].name.as_deref(), Some("third"));
        assert_eq!(listed[1].folder, None);

        let ids_only = decrypt_list_ciphers_with(
            &entries,
            &[ListField::Id],
            mock_decrypt,
        );
        assert_eq!(ids_only.len(), 3);
    }

    #[test]
    fn test_search_and_find_skip_undecryptable_entries_and_fields() {
        let entries = vec![
            make_raw_entry("id-1", "ok:alpha", Some("ok:work"), vec![]),
            make_raw_entry("id-2", "bad:broken", Some("ok:work"), vec![]),
            make_raw_entry(
                "id-3",
                "ok:gamma",
                Some("bad:folder"),
                vec![
                    ("ok:bad_field", Some("bad:secret")),
                    ("ok:good_field", Some("ok:needle")),
                ],
            ),
        ];

        let search_ciphers =
            collect_search_ciphers_with(&entries, mock_decrypt);
        assert_eq!(search_ciphers.len(), 2);
        assert_eq!(search_ciphers[0].0.id, "id-1");
        assert_eq!(search_ciphers[1].0.id, "id-3");
        assert_eq!(search_ciphers[1].1.folder, None);
        assert_eq!(search_ciphers[1].1.fields, vec!["needle".to_string()]);

        let found = find_entry_raw(
            &search_ciphers,
            &parse_needle("alpha").unwrap(),
            None,
            None,
            false,
        )
        .unwrap();
        assert_eq!(found.0.id, "id-1");

        let matched =
            search_entries_with(&entries, "needle", None, mock_decrypt);
        assert_eq!(matched.len(), 1);
        assert_eq!(matched[0].id, "id-3");
    }

    fn ssh_test_entry(
        name: &str,
        folder: Option<&str>,
        org_id: Option<&str>,
        ssh: bool,
    ) -> rbw::db::Entry {
        let mut entry = make_entry(name, None, None, &[]).0;
        entry.name = format!("ok:{name}");
        entry.folder = folder.map(|f| format!("ok:{f}"));
        entry.org_id = org_id.map(std::string::ToString::to_string);
        if ssh {
            entry.data = rbw::db::EntryData::SshKey {
                private_key: None,
                public_key: None,
                fingerprint: None,
            };
        }
        entry
    }

    #[test]
    fn ssh_duplicate_matches_personal_ssh_name_and_folder() {
        let entries = vec![
            ssh_test_entry("key", Some("work"), None, true),
            ssh_test_entry("loose", None, None, true),
            ssh_test_entry("login-only", None, None, false),
            ssh_test_entry("org-key", None, Some("org"), true),
            rbw::db::Entry {
                name: "undecryptable".to_string(),
                ..ssh_test_entry("x", None, None, true)
            },
        ];
        let dup = |name, folder| {
            ssh_duplicate_exists_with(&entries, name, folder, mock_decrypt)
        };
        assert!(dup("key", Some("work")));
        assert!(!dup("key", None));
        assert!(!dup("key", Some("other")));
        assert!(dup("loose", None));
        assert!(!dup("loose", Some("work")));
        assert!(!dup("login-only", None));
        assert!(!dup("org-key", None));
        assert!(!dup("undecryptable", None));
    }

    #[test]
    fn ssh_import_file_checks() {
        let dir = tempfile::tempdir().unwrap();
        assert!(read_ssh_private_key_file(dir.path())
            .unwrap_err()
            .to_string()
            .contains("not a regular file"));

        let big = dir.path().join("big");
        std::fs::write(
            &big,
            vec![
                b'a';
                usize::try_from(rbw::sshkey::MAX_IMPORT_SIZE).unwrap() + 1
            ],
        )
        .unwrap();
        assert!(read_ssh_private_key_file(&big)
            .unwrap_err()
            .to_string()
            .contains("larger than"));

        let ok = dir.path().join("ok");
        std::fs::write(&ok, "-----BEGIN OPENSSH PRIVATE KEY-----\n").unwrap();
        assert!(read_ssh_private_key_file(&ok).is_ok());
        assert!(
            read_ssh_private_key_file(&dir.path().join("missing")).is_err()
        );
    }

    const NOW: i64 = 1_709_210_096; // 2024-02-29T12:34:56Z

    fn ssh_entry(
        id: &str,
        name: &str,
        public_key: Option<&str>,
        reprompt: bool,
    ) -> rbw::db::Entry {
        let mut entry = make_raw_entry(
            id,
            name,
            None,
            vec![
                ("ok:rotated_at", Some("ok:2024-02-29T12:34:56Z")),
                ("ok:token", Some("HIDDEN-CIPHER")),
            ],
        );
        entry.fields[0].ty = Some(rbw::api::FieldType::Text);
        entry.fields[1].ty = Some(rbw::api::FieldType::Hidden);
        entry.data = rbw::db::EntryData::SshKey {
            private_key: Some("PRIVATE-CIPHER".to_string()),
            public_key: public_key.map(|k| format!("ok:{k}")),
            fingerprint: None,
        };
        if reprompt {
            entry.master_password_reprompt =
                rbw::api::CipherRepromptType::Password;
        }
        entry
    }

    fn ed25519_line(comment: &str) -> String {
        let key =
            rbw::sshkey::generate(rbw::sshkey::Algorithm::Ed25519, None, "")
                .unwrap();
        rbw::sshkey::key_material(&key, Some(comment))
            .unwrap()
            .public_key
    }

    fn meta(
        rotated: Option<&str>,
        created: Option<&str>,
        revised: Option<&str>,
    ) -> SshKeyMeta {
        SshKeyMeta {
            id: "id".to_string(),
            name: "k".to_string(),
            folder: None,
            public_key: None,
            info: rbw::sshkey::inspect_public_key(Some(&ed25519_line(""))),
            rotated_at: rotated.map(str::to_string),
            creation_date: created.map(str::to_string),
            revision_date: revised.map(str::to_string),
        }
    }

    #[test]
    fn effective_timestamp_fallback_order() {
        let m = meta(
            Some("2024-01-01T00:00:00Z"),
            Some("2023-01-01T00:00:00Z"),
            Some("2022-01-01T00:00:00Z"),
        );
        assert_eq!(
            effective_timestamp(&m).raw.as_deref(),
            Some("2024-01-01T00:00:00Z")
        );
        let m = meta(
            None,
            Some("2023-01-01T00:00:00.1234567Z"),
            Some("2022-01-01T00:00:00Z"),
        );
        assert_eq!(
            effective_timestamp(&m).raw.as_deref(),
            Some("2023-01-01T00:00:00.1234567Z")
        );
        let m = meta(None, None, Some("2022-01-01T00:00:00+02:00"));
        let e = effective_timestamp(&m);
        assert_eq!(e.raw.as_deref(), Some("2022-01-01T00:00:00+02:00"));
        assert_eq!(e.warnings, Vec::<String>::new());
        assert_eq!(effective_timestamp(&meta(None, None, None)).secs, None);
    }

    #[test]
    fn malformed_rotated_at_warns_and_falls_back() {
        let m =
            meta(Some("last tuesday"), Some("2023-01-01T00:00:00Z"), None);
        let e = effective_timestamp(&m);
        assert_eq!(e.raw.as_deref(), Some("2023-01-01T00:00:00Z"));
        assert_eq!(e.warnings.len(), 1);
        assert!(e.warnings[0].contains("rotated_at"));
        let r = audit_key(&m, None, NOW);
        assert!(r.has_problem());
    }

    #[test]
    fn audit_max_age_boundary_and_missing_timestamp() {
        // exactly 10 days old: not stale; one second more: stale
        let ten_days = "2024-02-19T12:34:56Z";
        let r = audit_key(&meta(Some(ten_days), None, None), Some(10), NOW);
        assert_eq!(r.statuses, ["ok"]);
        assert_eq!(r.age_days, Some(10));
        let r = audit_key(
            &meta(Some("2024-02-19T12:34:55Z"), None, None),
            Some(10),
            NOW,
        );
        assert_eq!(r.statuses, ["stale"]);
        // future timestamps count as age 0
        let r = audit_key(
            &meta(Some("2030-01-01T00:00:00Z"), None, None),
            Some(1),
            NOW,
        );
        assert_eq!(r.age_days, Some(0));
        assert_eq!(r.statuses, ["ok"]);
        // missing timestamps only warn when --max-age is used
        let none = meta(None, None, None);
        assert_eq!(
            audit_key(&none, None, NOW).warnings,
            Vec::<String>::new()
        );
        let r = audit_key(&none, Some(30), NOW);
        assert!(r.warnings[0].contains("rbw sync"));
        assert!(r.has_problem());
    }

    #[test]
    fn weak_and_unparseable_keys_are_flagged() {
        let mut m = meta(Some("2024-02-29T00:00:00Z"), None, None);
        m.info = rbw::sshkey::PublicInfo::unknown();
        let r = audit_key(&m, None, NOW);
        assert_eq!(r.statuses, ["unparseable"]);
        m.info = rbw::sshkey::PublicInfo {
            algorithm: "ssh-rsa".to_string(),
            bits: Some(2048),
            fingerprint: "SHA256:x".to_string(),
            comment: String::new(),
            health: rbw::sshkey::Health::Weak,
        };
        let r = audit_key(&m, Some(1), NOW + 5 * 86_400);
        assert_eq!(r.statuses, ["weak", "stale"]);
    }

    #[test]
    fn strict_exit_conditions() {
        let healthy = meta(Some("2024-02-29T00:00:00Z"), None, None);
        let rows = vec![(healthy.clone(), audit_key(&healthy, None, NOW))];
        assert!(!audit_should_fail(&rows, 0));
        assert!(audit_should_fail(&rows, 1)); // skipped undecryptable entry
        let mut weak = healthy;
        weak.info = rbw::sshkey::PublicInfo::unknown();
        let rows = vec![(weak.clone(), audit_key(&weak, None, NOW))];
        assert!(audit_should_fail(&rows, 0));
        let nots = meta(None, None, None);
        let rows = vec![(nots.clone(), audit_key(&nots, Some(5), NOW))];
        assert!(audit_should_fail(&rows, 0));
        let rows = vec![(nots.clone(), audit_key(&nots, None, NOW))];
        assert!(!audit_should_fail(&rows, 0));
    }

    #[test]
    fn metadata_path_never_decrypts_secrets_even_with_reprompt() {
        let line = ed25519_line("me@host");
        let entry = ssh_entry("id1", "ok:deploy", Some(&line), true);
        let seen = std::cell::RefCell::new(Vec::new());
        let decrypt = |v: &str, k: Option<&str>, o: Option<&str>| {
            seen.borrow_mut().push(v.to_string());
            mock_decrypt(v, k, o)
        };
        let (metas, skipped) =
            collect_ssh_metas_with(std::slice::from_ref(&entry), decrypt);
        assert_eq!(skipped, 0);
        let seen = seen.borrow();
        assert!(!seen.iter().any(|v| v == "PRIVATE-CIPHER"));
        assert!(!seen.iter().any(|v| v == "HIDDEN-CIPHER"));
        let m = &metas[0];
        assert_eq!(m.name, "deploy");
        assert_eq!(m.info.algorithm, "ssh-ed25519");
        assert_eq!(m.rotated_at.as_deref(), Some("2024-02-29T12:34:56Z"));

        let json = ssh_list_json(&metas).unwrap();
        assert!(!json.contains("private_key"));
        assert!(!json.contains("PRIVATE"));
        let rows = vec![(m.clone(), audit_key(m, Some(1), NOW))];
        assert!(!audit_json(&rows).unwrap().contains("private"));
        let inspect = ssh_inspect_lines(
            m,
            Some("note"),
            &[
                ("rotated_at".to_string(), Some("x".to_string())),
                ("token".to_string(), None),
            ],
        )
        .join("\n");
        assert!(inspect.contains("token: <hidden>"));
        assert!(!inspect.contains("HIDDEN-CIPHER"));
        assert!(inspect.contains("Comment: me@host"));
        assert!(!inspect.contains("PRIVATE"));
    }

    #[test]
    fn corrupt_public_key_uses_sentinels_and_undecryptable_is_skipped() {
        let bad = ssh_entry("id2", "ok:broken", Some("not a key"), false);
        let missing = ssh_entry("id3", "ok:missing", None, false);
        let undecryptable = ssh_entry("id4", "garbage", None, false);
        let login = make_raw_entry("id5", "ok:login", None, vec![]);
        let (metas, skipped) = collect_ssh_metas_with(
            &[bad, missing, undecryptable, login],
            mock_decrypt,
        );
        assert_eq!(skipped, 1);
        assert_eq!(metas.len(), 2);
        for m in &metas {
            assert_eq!(m.info.algorithm, "unknown");
        }
        let tsv = ssh_list_tsv(&metas);
        assert_eq!(tsv[0], "broken\t\tunknown\t-\t-\t2024-02-29T12:34:56Z");
        let json = ssh_list_json(&metas).unwrap();
        assert!(json.contains("\"bits\": null"));
    }

    #[test]
    fn tsv_rows_stay_on_one_line() {
        let mut m = meta(None, None, None);
        m.name = "a\tb\nc".to_string();
        let row = &ssh_list_tsv(&[m])[0];
        assert_eq!(row.matches('\t').count(), 5);
        assert!(!row.contains('\n'));
        assert!(row.ends_with("\t-"));
    }

    #[allow(clippy::unnecessary_wraps)]
    fn mock_encrypt(
        plaintext: &str,
        _entry_key: Option<&str>,
        _org_id: Option<&str>,
    ) -> anyhow::Result<String> {
        Ok(format!("enc:{plaintext}"))
    }

    fn new_material() -> rbw::sshkey::KeyMaterial {
        let key = rbw::sshkey::generate(
            rbw::sshkey::Algorithm::Ed25519,
            None,
            "new",
        )
        .unwrap();
        rbw::sshkey::key_material(&key, None).unwrap()
    }

    #[test]
    fn rotation_keeps_hidden_fields_verbatim_and_updates_rotated_at() {
        let entry = ssh_entry("id", "ok:k", None, true);
        let material = new_material();
        let decrypted = std::cell::RefCell::new(Vec::new());
        let parts = build_rotated_parts_with(
            &entry,
            &material,
            "2025-01-02T03:04:05Z",
            Some("SHA256:old"),
            |value, key, org| {
                decrypted.borrow_mut().push(value.to_string());
                mock_decrypt(value, key, org)
            },
            mock_encrypt,
        )
        .unwrap();

        // the hidden value and the private key are never decrypted
        let decrypted = decrypted.borrow();
        assert!(!decrypted.iter().any(|v| v == "HIDDEN-CIPHER"));
        assert!(!decrypted.iter().any(|v| v == "PRIVATE-CIPHER"));

        assert_eq!(parts.fields.len(), 2);
        assert_eq!(parts.fields[1], entry.fields[1]);
        assert_eq!(
            parts.fields[0].value.as_deref(),
            Some("enc:2025-01-02T03:04:05Z")
        );
        assert_eq!(parts.fields[0].name, entry.fields[0].name);
        assert_eq!(parts.fields[0].ty, Some(rbw::api::FieldType::Text));
    }

    #[test]
    fn rotation_adds_rotated_at_as_text_next_to_hidden_namesake() {
        let mut entry = ssh_entry("id", "ok:k", None, false);
        entry.fields.remove(0);
        entry.fields.push(rbw::db::Field {
            ty: Some(rbw::api::FieldType::Hidden),
            name: Some("ok:rotated_at".to_string()),
            value: Some("HIDDEN-ROTATED".to_string()),
            linked_id: None,
        });
        let parts = build_rotated_parts_with(
            &entry,
            &new_material(),
            "2025-01-02T03:04:05Z",
            None,
            mock_decrypt,
            mock_encrypt,
        )
        .unwrap();
        assert_eq!(parts.fields.len(), 3);
        assert_eq!(parts.fields[1], entry.fields[1]);
        assert_eq!(parts.fields[2].ty, Some(rbw::api::FieldType::Text));
        assert_eq!(parts.fields[2].name.as_deref(), Some("enc:rotated_at"));
    }

    #[test]
    fn rotation_appends_to_notes_and_never_stores_private_key_plaintext() {
        let mut entry = ssh_entry("id", "ok:k", None, false);
        entry.notes = Some("ok:keep me".to_string());
        let material = new_material();
        let parts = build_rotated_parts_with(
            &entry,
            &material,
            "2025-01-02T03:04:05Z",
            Some("SHA256:old"),
            mock_decrypt,
            mock_encrypt,
        )
        .unwrap();
        assert_eq!(
            parts.notes,
            "enc:keep me\n\nRotated 2025-01-02T03:04:05Z: previous \
             fingerprint SHA256:old"
        );
        let rbw::db::EntryData::SshKey {
            private_key,
            public_key,
            fingerprint,
        } = &parts.data
        else {
            panic!("not an ssh key");
        };
        assert_eq!(
            private_key.as_deref(),
            Some(format!("enc:{}", *material.private_key).as_str())
        );
        assert_eq!(
            public_key.as_deref(),
            Some(format!("enc:{}", material.public_key).as_str())
        );
        assert_eq!(
            fingerprint.as_deref(),
            Some(format!("enc:{}", material.fingerprint).as_str())
        );
        assert!(!parts.notes.contains(&*material.private_key));
        assert!(parts.fields.iter().all(|f| {
            !f.value
                .as_deref()
                .unwrap_or("")
                .contains(&*material.private_key)
        }));
        assert_eq!(
            append_rotation_note(None, &rotation_note("T", None)),
            "Rotated T: previous fingerprint unknown"
        );
    }

    #[test]
    fn rotation_fails_closed_on_undecryptable_notes_or_field_names() {
        let mut entry = ssh_entry("id", "ok:k", None, false);
        entry.notes = Some("garbage".to_string());
        let err = build_rotated_parts_with(
            &entry,
            &new_material(),
            "T",
            None,
            mock_decrypt,
            mock_encrypt,
        );
        assert!(err.is_err());

        let mut entry = ssh_entry("id", "ok:k", None, false);
        entry.fields[1].name = Some("garbage".to_string());
        assert!(decrypt_rotation_context_with(&entry, mock_decrypt).is_err());
    }

    #[test]
    fn old_fingerprint_prefers_stored_then_derived() {
        let line = ed25519_line("");
        let info = rbw::sshkey::inspect_public_key(Some(&line));
        let mut entry = ssh_entry("id", "ok:k", None, false);
        assert_eq!(
            old_fingerprint_with(&entry, &info, mock_decrypt),
            Some(info.fingerprint.clone())
        );
        entry.data = rbw::db::EntryData::SshKey {
            private_key: None,
            public_key: None,
            fingerprint: Some("ok:SHA256:stored".to_string()),
        };
        assert_eq!(
            old_fingerprint_with(&entry, &info, mock_decrypt).as_deref(),
            Some("SHA256:stored")
        );
        assert_eq!(
            old_fingerprint_with(
                &ssh_entry("id", "ok:k", None, false),
                &rbw::sshkey::PublicInfo::unknown(),
                mock_decrypt
            ),
            None
        );
    }

    #[test]
    fn revision_conflict_aborts() {
        let mut before = ssh_entry("id", "ok:k", None, false);
        before.revision_date = Some("2025-01-01T00:00:00Z".to_string());
        let same = before.clone();
        assert!(check_revision_unchanged(&before, Some(&same)).is_ok());

        let mut changed = before.clone();
        changed.revision_date = Some("2025-01-01T00:00:01Z".to_string());
        assert!(check_revision_unchanged(&before, Some(&changed)).is_err());
        assert!(check_revision_unchanged(&before, None).is_err());

        let mut missing = before;
        missing.revision_date = None;
        assert!(check_revision_unchanged(&missing, Some(&missing)).is_err());
    }

    #[test]
    fn confirmation_requires_tty_or_yes() {
        assert_eq!(
            rotate_confirm_mode(true, false).unwrap(),
            RotateConfirm::Skip
        );
        assert_eq!(
            rotate_confirm_mode(true, true).unwrap(),
            RotateConfirm::Skip
        );
        assert_eq!(
            rotate_confirm_mode(false, true).unwrap(),
            RotateConfirm::Prompt
        );
        assert!(rotate_confirm_mode(false, false).is_err());
        assert!(is_affirmative(" Y\n"));
        assert!(is_affirmative("yes"));
        assert!(!is_affirmative(""));
        assert!(!is_affirmative("n"));
    }

    fn rsa_info(bits: u32) -> rbw::sshkey::PublicInfo {
        rbw::sshkey::PublicInfo {
            algorithm: "ssh-rsa".to_string(),
            bits: Some(bits),
            fingerprint: "SHA256:x".to_string(),
            comment: String::new(),
            health: rbw::sshkey::Health::Ok,
        }
    }

    #[test]
    fn rotation_algorithm_rules() {
        use rbw::sshkey::Algorithm;
        let ed = rbw::sshkey::inspect_public_key(Some(&ed25519_line("")));

        // keeps the current algorithm
        assert_eq!(
            resolve_rotation_key(&ed, None, None).unwrap(),
            (Algorithm::Ed25519, None)
        );
        // keeps RSA size when >= 3072, upgrades weaker keys to 4096
        assert_eq!(
            resolve_rotation_key(&rsa_info(3072), None, None).unwrap(),
            (Algorithm::Rsa, Some(3072))
        );
        assert_eq!(
            resolve_rotation_key(&rsa_info(2048), None, None).unwrap(),
            (Algorithm::Rsa, Some(4096))
        );
        // explicit bits win but must be >= 3072
        assert_eq!(
            resolve_rotation_key(&rsa_info(2048), None, Some(3072)).unwrap(),
            (Algorithm::Rsa, Some(3072))
        );
        assert!(
            resolve_rotation_key(&rsa_info(4096), None, Some(2048)).is_err()
        );
        // bits are rejected for non-RSA keys, current or overridden
        assert!(resolve_rotation_key(&ed, None, Some(4096)).is_err());
        assert!(resolve_rotation_key(
            &rsa_info(4096),
            Some(Algorithm::Ed25519),
            Some(4096)
        )
        .is_err());
        // switching to RSA from another algorithm defaults to 4096
        assert_eq!(
            resolve_rotation_key(&ed, Some(Algorithm::Rsa), None).unwrap(),
            (Algorithm::Rsa, Some(4096))
        );
        // ssh-dss and unparseable keys require --algorithm
        let mut dss = rsa_info(1024);
        dss.algorithm = "ssh-dss".to_string();
        assert!(resolve_rotation_key(&dss, None, None).is_err());
        assert_eq!(
            resolve_rotation_key(&dss, Some(Algorithm::Ed25519), None)
                .unwrap(),
            (Algorithm::Ed25519, None)
        );
        let unknown = rbw::sshkey::PublicInfo::unknown();
        let err = resolve_rotation_key(&unknown, None, None).unwrap_err();
        assert!(err.to_string().contains("--algorithm"));
    }
}
