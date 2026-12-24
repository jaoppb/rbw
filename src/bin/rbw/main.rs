use std::io::Write as _;

use anyhow::Context as _;
use clap::{CommandFactory as _, Parser as _};

mod actions;
mod commands;
mod sock;

#[derive(Debug, clap::Args)]
struct FindArgs {
    #[arg(help = "Name, URI or UUID of the entry to display", value_parser = commands::parse_needle)]
    needle: commands::Needle,
    #[arg(help = "Username of the entry to display")]
    user: Option<String>,
    #[arg(long, help = "Folder name to search in")]
    folder: Option<String>,
    #[arg(short, long, help = "Ignore case")]
    ignorecase: bool,
}

#[derive(Debug, clap::Parser)]
#[command(version, about = "Unofficial Bitwarden CLI")]
enum Opt {
    #[command(about = "Get or set configuration options")]
    Config {
        #[command(subcommand)]
        config: Config,
    },

    #[command(
        about = "Register this device with the Bitwarden server",
        long_about = "Register this device with the Bitwarden server\n\n\
            The official Bitwarden server includes bot detection to prevent \
            brute force attacks. In order to avoid being detected as bot \
            traffic, you will need to use this command to log in with your \
            personal API key (instead of your password) first before regular \
            logins will work."
    )]
    Register,

    #[command(about = "Log in to the Bitwarden server")]
    Login,

    #[command(about = "Unlock the local Bitwarden database")]
    Unlock,

    #[command(about = "Check if the local Bitwarden database is unlocked")]
    Unlocked,

    #[command(about = "Update the local copy of the Bitwarden database")]
    Sync,

    #[command(
        about = "List all entries in the local Bitwarden database",
        visible_alias = "ls"
    )]
    List {
        #[arg(
            long,
            help = "Fields to display. \
                Available options are id, name, user, folder, type. \
                Multiple fields will be separated by tabs.",
            default_value = "name",
            use_value_delimiter = true
        )]
        fields: Vec<String>,
        #[structopt(long, help = "Display output as JSON")]
        raw: bool,
    },

    #[command(about = "Display the password for a given entry")]
    Get {
        #[command(flatten)]
        find_args: FindArgs,
        #[arg(short, long, help = "Field to get")]
        field: Option<String>,
        #[arg(long, help = "Display the notes in addition to the password")]
        full: bool,
        #[structopt(long, help = "Display output as JSON")]
        raw: bool,
        #[cfg(feature = "clipboard")]
        #[structopt(short, long, help = "Copy result to clipboard")]
        clipboard: bool,
        #[structopt(short, long, help = "List fields in this entry")]
        list_fields: bool,
    },

    #[command(about = "Search for entries")]
    Search {
        #[arg(help = "Search term to locate entries")]
        term: String,
        #[arg(
            long,
            help = "Fields to display. \
                Available options are id, name, user, folder. \
                Multiple fields will be separated by tabs.",
            default_value = "name",
            use_value_delimiter = true
        )]
        fields: Vec<String>,
        #[arg(long, help = "Folder name to search in")]
        folder: Option<String>,
        #[structopt(long, help = "Display output as JSON")]
        raw: bool,
    },

    #[command(
        about = "Display the authenticator code for a given entry",
        visible_alias = "totp"
    )]
    Code {
        #[command(flatten)]
        find_args: FindArgs,
        #[cfg(feature = "clipboard")]
        #[structopt(long, help = "Copy result to clipboard")]
        clipboard: bool,
    },

    #[command(
        about = "Add a new password to the database",
        long_about = "Add a new password to the database\n\n\
            This command will open a text editor to enter \
            the password and notes. The editor to use is determined \
            by the value of the $VISUAL or $EDITOR environment variables.
            The first line will be saved as the password and the \
            remainder will be saved as a note."
    )]
    Add {
        #[arg(help = "Name of the password entry")]
        name: String,
        #[arg(help = "Username for the password entry")]
        user: Option<String>,
        #[arg(
            long,
            help = "URI for the password entry",
            number_of_values = 1
        )]
        uri: Vec<String>,
        #[arg(long, help = "Folder for the password entry")]
        folder: Option<String>,
    },

    #[command(
        about = "Generate a new password",
        long_about = "Generate a new password\n\n\
            If given a password entry name, also save the generated \
            password to the database.",
        visible_alias = "gen",
        group = clap::ArgGroup::new("password-type").args(&[
            "no_symbols",
            "only_numbers",
            "nonconfusables",
            "diceware",
        ])
    )]
    Generate {
        #[arg(help = "Length of the password to generate")]
        len: usize,
        #[arg(help = "Name of the password entry")]
        name: Option<String>,
        #[arg(help = "Username for the password entry")]
        user: Option<String>,
        #[arg(
            long,
            help = "URI for the password entry",
            number_of_values = 1
        )]
        uri: Vec<String>,
        #[arg(long, help = "Folder for the password entry")]
        folder: Option<String>,
        #[arg(
            long = "no-symbols",
            help = "Generate a password with no special characters"
        )]
        no_symbols: bool,
        #[arg(
            long = "only-numbers",
            help = "Generate a password consisting of only numbers"
        )]
        only_numbers: bool,
        #[arg(
            long,
            help = "Generate a password without visually similar \
                characters (useful for passwords intended to be \
                written down)"
        )]
        nonconfusables: bool,
        #[arg(
            long,
            help = "Generate a password of multiple dictionary \
                words chosen from the EFF word list. The len \
                parameter for this option will set the number \
                of words to generate, rather than characters."
        )]
        diceware: bool,
    },

    #[command(
        about = "Modify an existing password",
        long_about = "Modify an existing password\n\n\
            This command will open a text editor with the existing \
            password and notes of the given entry for editing. \
            The editor to use is determined  by the value of the \
            $VISUAL or $EDITOR environment variables. The first line \
            will be saved as the password and the remainder will be saved \
            as a note."
    )]
    Edit {
        #[command(flatten)]
        find_args: FindArgs,
    },

    #[command(about = "Remove a given entry", visible_alias = "rm")]
    Remove {
        #[command(flatten)]
        find_args: FindArgs,
    },

    #[command(about = "View the password history for a given entry")]
    History {
        #[command(flatten)]
        find_args: FindArgs,
    },

    #[command(about = "Run vault migration commands")]
    Migrate {
        #[command(subcommand)]
        migrate: Migrate,
    },

    #[command(about = "Manage SSH key entries")]
    Ssh {
        #[command(subcommand)]
        ssh: Ssh,
    },

    #[command(about = "Lock the password database")]
    Lock,

    #[command(about = "Remove the local copy of the password database")]
    Purge,

    #[command(name = "stop-agent", about = "Terminate the background agent")]
    StopAgent,

    #[command(
        name = "gen-completions",
        about = "Generate completion script for the given shell"
    )]
    GenCompletions { shell: CompletionShell },
}

impl Opt {
    fn subcommand_name(&self) -> String {
        match self {
            Self::Config { config } => {
                format!("config {}", config.subcommand_name())
            }
            Self::Register => "register".to_string(),
            Self::Login => "login".to_string(),
            Self::Unlock => "unlock".to_string(),
            Self::Unlocked => "unlocked".to_string(),
            Self::Sync => "sync".to_string(),
            Self::List { .. } => "list".to_string(),
            Self::Get { .. } => "get".to_string(),
            Self::Search { .. } => "search".to_string(),
            Self::Code { .. } => "code".to_string(),
            Self::Add { .. } => "add".to_string(),
            Self::Generate { .. } => "generate".to_string(),
            Self::Edit { .. } => "edit".to_string(),
            Self::Remove { .. } => "remove".to_string(),
            Self::History { .. } => "history".to_string(),
            Self::Migrate { migrate } => {
                format!("migrate {}", migrate.subcommand_name())
            }
            Self::Ssh { ssh } => format!("ssh {}", ssh.subcommand_name()),
            Self::Lock => "lock".to_string(),
            Self::Purge => "purge".to_string(),
            Self::StopAgent => "stop-agent".to_string(),
            Self::GenCompletions { .. } => "gen-completions".to_string(),
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, clap::ValueEnum)]
enum CompletionShell {
    Bash,
    Zsh,
    Fish,
    Powershell,
    Elvish,
    Nushell,
    Fig,
}

#[derive(Debug, clap::Parser)]
enum Config {
    #[command(about = "Show the values of all configuration settings")]
    Show,
    #[command(about = "Set a configuration option")]
    Set {
        #[arg(help = "Configuration key to set")]
        key: String,
        #[arg(help = "Value to set the configuration option to")]
        value: String,
    },
    #[command(about = "Reset a configuration option to its default")]
    Unset {
        #[arg(help = "Configuration key to unset")]
        key: String,
    },
}

impl Config {
    fn subcommand_name(&self) -> String {
        match self {
            Self::Show => "show",
            Self::Set { .. } => "set",
            Self::Unset { .. } => "unset",
        }
        .to_string()
    }
}

#[derive(Debug, clap::Parser)]
enum Migrate {
    #[command(
        about = "Migrate entries without per-item keys to use per-item keys, \
            and repair attachments broken by an earlier migration"
    )]
    Keys {
        #[arg(
            long,
            help = "Show entries that would be migrated without modifying them"
        )]
        dry_run: bool,
    },
}

#[derive(Copy, Clone, Debug, clap::ValueEnum)]
enum SshAlgorithm {
    #[value(name = "mldsa44-ed25519")]
    Mldsa44Ed25519,
    #[value(name = "ed25519")]
    Ed25519,
    #[value(name = "ecdsa-p256")]
    EcdsaP256,
    #[value(name = "ecdsa-p384")]
    EcdsaP384,
    #[value(name = "ecdsa-p521")]
    EcdsaP521,
    #[value(name = "rsa")]
    Rsa,
}

impl From<SshAlgorithm> for rbw::sshkey::Algorithm {
    fn from(alg: SshAlgorithm) -> Self {
        match alg {
            SshAlgorithm::Mldsa44Ed25519 => Self::MlDsa44Ed25519,
            SshAlgorithm::Ed25519 => Self::Ed25519,
            SshAlgorithm::EcdsaP256 => Self::EcdsaP256,
            SshAlgorithm::EcdsaP384 => Self::EcdsaP384,
            SshAlgorithm::EcdsaP521 => Self::EcdsaP521,
            SshAlgorithm::Rsa => Self::Rsa,
        }
    }
}

#[derive(Debug, clap::Parser)]
enum Ssh {
    #[command(
        about = "Generate a new SSH key and store it in the vault",
        long_about = "Generate a new SSH key and store it in the vault\n\n\
            Prints only the OpenSSH public key line to stdout. The default \
            algorithm (mldsa44-ed25519) requires OpenSSH >= 10.6p2; use \
            --algorithm ed25519 for broader compatibility."
    )]
    Generate {
        #[arg(help = "Name of the new SSH key entry")]
        name: String,
        #[arg(
            long,
            value_enum,
            help = "Key algorithm [default: mldsa44-ed25519]"
        )]
        algorithm: Option<SshAlgorithm>,
        #[arg(
            long,
            help = "RSA key size in bits (rsa only, default 4096, minimum 3072)"
        )]
        bits: Option<u32>,
        #[arg(long, help = "Comment to embed in the key")]
        comment: Option<String>,
        #[arg(long, help = "Folder name to store the entry in")]
        folder: Option<String>,
    },
    #[command(
        about = "Import an existing OpenSSH private key into the vault",
        long_about = "Import an existing OpenSSH private key into the vault\n\n\
            Passphrase-protected keys are decrypted via pinentry and stored \
            unencrypted inside the end-to-end encrypted vault item. Prints \
            only the OpenSSH public key line to stdout."
    )]
    Import {
        #[arg(help = "Name of the new SSH key entry")]
        name: String,
        #[arg(help = "Path to the OpenSSH private key file")]
        path: std::path::PathBuf,
        #[arg(long, help = "Comment overriding the key's embedded comment")]
        comment: Option<String>,
        #[arg(long, help = "Folder name to store the entry in")]
        folder: Option<String>,
    },
    #[command(
        about = "List SSH key entries (never prints private keys)",
        long_about = "List SSH key entries (never prints private keys)\n\n\
            Columns: name, folder, algorithm, bits, fingerprint, \
            effective_timestamp (rotated_at, else creationDate, else \
            revisionDate; `-` when absent)."
    )]
    List {
        #[arg(long, help = "Output JSON instead of TSV")]
        raw: bool,
    },
    #[command(
        about = "Show non-sensitive details of an SSH key entry",
        long_about = "Show non-sensitive details of an SSH key entry\n\n\
            Never prints the private key or hidden custom fields. Use \
            `rbw get --field private_key` to export a private key."
    )]
    Inspect {
        #[arg(help = "Name or UUID of the SSH key entry", value_parser = commands::parse_needle)]
        needle: commands::Needle,
        #[arg(long, help = "Folder name to search in")]
        folder: Option<String>,
        #[arg(short, long, help = "Ignore case")]
        ignorecase: bool,
    },
    #[command(
        about = "Audit SSH key entries for weak keys and stale rotation",
        long_about = "Audit SSH key entries for weak keys and stale rotation\n\n\
            Flags ssh-dss, RSA < 3072 bits, and unparseable keys. With \
            --max-age, also flags keys whose rotated_at (else creationDate, \
            else revisionDate) is older than the given number of days. \
            Exits 0 unless --strict is given."
    )]
    Audit {
        #[arg(long, value_name = "DAYS", help = "Flag keys older than DAYS")]
        max_age: Option<u64>,
        #[arg(
            long,
            help = "Exit non-zero on weak/unparseable/stale keys or warnings"
        )]
        strict: bool,
        #[arg(long, help = "Output JSON instead of TSV")]
        raw: bool,
    },
    #[command(
        about = "Rotate an SSH key in place, keeping the vault item",
        long_about = "Rotate an SSH key in place, keeping the vault item\n\n\
            Replaces the private key, public key and fingerprint of an \
            existing SSH key entry, keeping its folder, organization, \
            favorite, reprompt setting and custom fields. The old \
            fingerprint and the rotation date are appended to the notes and \
            a `rotated_at` custom field is set. Prints only the new public \
            key to stdout. The algorithm (and RSA size, when at least 3072 \
            bits) is kept unless overridden; RSA keys below 3072 bits are \
            upgraded to 4096 bits, and ssh-dss or unparseable keys require \
            --algorithm. Asks for confirmation on a terminal; scripts must \
            pass --yes. Deploy the new public key before removing the old \
            one, as the old private key is not kept."
    )]
    Rotate {
        #[arg(help = "Name or UUID of the SSH key entry", value_parser = commands::parse_needle)]
        needle: commands::Needle,
        #[arg(long, help = "Folder name to search in")]
        folder: Option<String>,
        #[arg(short, long, help = "Ignore case")]
        ignorecase: bool,
        #[arg(
            long,
            value_enum,
            help = "Key algorithm [default: keep the current one]"
        )]
        algorithm: Option<SshAlgorithm>,
        #[arg(long, help = "RSA key size in bits (rsa only, minimum 3072)")]
        bits: Option<u32>,
        #[arg(
            long,
            help = "Comment for the new key [default: keep the current one]"
        )]
        comment: Option<String>,
        #[arg(long, help = "Do not ask for confirmation")]
        yes: bool,
    },
}

impl Ssh {
    fn subcommand_name(&self) -> String {
        match self {
            Self::Generate { .. } => "generate",
            Self::Import { .. } => "import",
            Self::List { .. } => "list",
            Self::Inspect { .. } => "inspect",
            Self::Audit { .. } => "audit",
            Self::Rotate { .. } => "rotate",
        }
        .to_string()
    }
}

impl Migrate {
    fn subcommand_name(&self) -> String {
        match self {
            Self::Keys { .. } => "keys",
        }
        .to_string()
    }
}

fn gen_completions(shell: CompletionShell) {
    match shell {
        CompletionShell::Bash => {
            clap_complete::generate(
                clap_complete::Shell::Bash,
                &mut Opt::command(),
                "rbw",
                &mut std::io::stdout(),
            );
            println!("{}", include_str!("completion/rbw.bash"));
        }
        CompletionShell::Fish => {
            clap_complete::generate(
                clap_complete::Shell::Fish,
                &mut Opt::command(),
                "rbw",
                &mut std::io::stdout(),
            );
            println!("{}", include_str!("completion/rbw.fish"));
        }
        CompletionShell::Zsh => {
            clap_complete::generate(
                clap_complete::Shell::Zsh,
                &mut Opt::command(),
                "rbw",
                &mut std::io::stdout(),
            );
            println!("{}", include_str!("completion/rbw.zsh"));
        }
        CompletionShell::Powershell => {
            clap_complete::generate(
                clap_complete::Shell::PowerShell,
                &mut Opt::command(),
                "rbw",
                &mut std::io::stdout(),
            );
        }
        CompletionShell::Elvish => {
            clap_complete::generate(
                clap_complete::Shell::Elvish,
                &mut Opt::command(),
                "rbw",
                &mut std::io::stdout(),
            );
        }
        CompletionShell::Nushell => {
            clap_complete::generate(
                clap_complete_nushell::Nushell,
                &mut Opt::command(),
                "rbw",
                &mut std::io::stdout(),
            );
        }
        CompletionShell::Fig => {
            clap_complete::generate(
                clap_complete_fig::Fig,
                &mut Opt::command(),
                "rbw",
                &mut std::io::stdout(),
            );
        }
    }
}

#[allow(clippy::struct_excessive_bools)]
struct GetArgs {
    find_args: FindArgs,
    field: Option<String>,
    full: bool,
    raw: bool,
    clipboard: bool,
    list_fields: bool,
}

fn run_get(args: &GetArgs) -> anyhow::Result<()> {
    commands::get(
        args.find_args.needle.clone(),
        args.find_args.user.as_deref(),
        args.find_args.folder.as_deref(),
        commands::GetOptions {
            field: args.field.as_deref(),
            full: args.full,
            raw: args.raw,
            clipboard: args.clipboard,
            ignore_case: args.find_args.ignorecase,
            list_fields: args.list_fields,
        },
    )
}

#[allow(clippy::struct_excessive_bools)]
struct GenerateArgs<'a> {
    len: usize,
    name: Option<&'a str>,
    user: Option<&'a str>,
    uri: &'a [String],
    folder: Option<&'a str>,
    no_symbols: bool,
    only_numbers: bool,
    nonconfusables: bool,
    diceware: bool,
}

fn parse_uris(
    uri: &[String],
) -> Vec<(String, Option<rbw::api::UriMatchType>)> {
    uri.iter()
        // XXX not sure what the ui for specifying the match type
        // should be
        .map(|uri| (uri.clone(), None))
        .collect()
}

fn run_generate(args: &GenerateArgs<'_>) -> anyhow::Result<()> {
    let ty = if args.no_symbols {
        rbw::pwgen::Type::NoSymbols
    } else if args.only_numbers {
        rbw::pwgen::Type::Numbers
    } else if args.nonconfusables {
        rbw::pwgen::Type::NonConfusables
    } else if args.diceware {
        rbw::pwgen::Type::Diceware
    } else {
        rbw::pwgen::Type::AllChars
    };
    commands::generate(
        args.name,
        args.user,
        &parse_uris(args.uri),
        args.folder,
        args.len,
        ty,
    )
}

fn run_find_action(
    find_args: FindArgs,
    action: fn(
        commands::Needle,
        Option<&str>,
        Option<&str>,
        bool,
    ) -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    action(
        find_args.needle,
        find_args.user.as_deref(),
        find_args.folder.as_deref(),
        find_args.ignorecase,
    )
}

fn run_migrate(migrate: &Migrate) -> anyhow::Result<()> {
    match migrate {
        Migrate::Keys { dry_run } => commands::migrate_keys(*dry_run),
    }
}

fn run_config(config: Config) -> anyhow::Result<()> {
    match config {
        Config::Show => commands::config_show(),
        Config::Set { key, value } => commands::config_set(&key, &value),
        Config::Unset { key } => commands::config_unset(&key),
    }
}

fn run_ssh(ssh: Ssh) -> anyhow::Result<()> {
    match ssh {
        Ssh::Generate {
            name,
            algorithm,
            bits,
            comment,
            folder,
        } => commands::ssh_generate(
            &name,
            algorithm.map(Into::into),
            bits,
            comment.as_deref(),
            folder.as_deref(),
        ),
        Ssh::Import {
            name,
            path,
            comment,
            folder,
        } => commands::ssh_import(
            &name,
            &path,
            comment.as_deref(),
            folder.as_deref(),
        ),
        Ssh::List { raw } => commands::ssh_list(raw),
        Ssh::Inspect {
            needle,
            folder,
            ignorecase,
        } => commands::ssh_inspect(&needle, folder.as_deref(), ignorecase),
        Ssh::Audit {
            max_age,
            strict,
            raw,
        } => commands::ssh_audit(max_age, strict, raw),
        Ssh::Rotate {
            needle,
            folder,
            ignorecase,
            algorithm,
            bits,
            comment,
            yes,
        } => commands::ssh_rotate(&commands::SshRotateArgs {
            needle: &needle,
            folder: folder.as_deref(),
            ignore_case: ignorecase,
            algorithm: algorithm.map(Into::into),
            bits,
            comment: comment.as_deref(),
            yes,
        }),
    }
}

fn run(opt: Opt) -> anyhow::Result<()> {
    match opt {
        Opt::Config { config } => run_config(config),
        Opt::Register => commands::register(),
        Opt::Login => commands::login(),
        Opt::Unlock => commands::unlock(),
        Opt::Unlocked => commands::unlocked(),
        Opt::Sync => commands::sync(),
        Opt::List { fields, raw } => commands::list(&fields, raw),
        Opt::Get {
            find_args,
            field,
            full,
            raw,
            #[cfg(feature = "clipboard")]
            clipboard,
            list_fields,
        } => run_get(&GetArgs {
            find_args,
            field,
            full,
            raw,
            #[cfg(feature = "clipboard")]
            clipboard,
            #[cfg(not(feature = "clipboard"))]
            clipboard: false,
            list_fields,
        }),
        Opt::Search {
            term,
            fields,
            folder,
            raw,
        } => commands::search(&term, &fields, folder.as_deref(), raw),
        Opt::Code {
            find_args,
            #[cfg(feature = "clipboard")]
            clipboard,
        } => {
            #[cfg(not(feature = "clipboard"))]
            let clipboard = false;
            commands::code(
                find_args.needle,
                find_args.user.as_deref(),
                find_args.folder.as_deref(),
                clipboard,
                find_args.ignorecase,
            )
        }
        Opt::Add {
            name,
            user,
            uri,
            folder,
        } => commands::add(
            &name,
            user.as_deref(),
            &parse_uris(&uri),
            folder.as_deref(),
        ),
        Opt::Generate {
            len,
            name,
            user,
            uri,
            folder,
            no_symbols,
            only_numbers,
            nonconfusables,
            diceware,
        } => run_generate(&GenerateArgs {
            len,
            name: name.as_deref(),
            user: user.as_deref(),
            uri: &uri,
            folder: folder.as_deref(),
            no_symbols,
            only_numbers,
            nonconfusables,
            diceware,
        }),
        Opt::Edit { find_args } => run_find_action(find_args, commands::edit),
        Opt::Remove { find_args } => {
            run_find_action(find_args, commands::remove)
        }
        Opt::History { find_args } => {
            run_find_action(find_args, commands::history)
        }
        Opt::Migrate { migrate } => run_migrate(&migrate),
        Opt::Ssh { ssh } => run_ssh(ssh),
        Opt::Lock => commands::lock(),
        Opt::Purge => commands::purge(),
        Opt::StopAgent => commands::stop_agent(),
        Opt::GenCompletions { shell } => {
            gen_completions(shell);
            Ok(())
        }
    }
}

fn main() {
    let opt = Opt::parse();

    env_logger::Builder::from_env(
        env_logger::Env::default().default_filter_or("info"),
    )
    .format(|buf, record| {
        if let Some((terminal_size::Width(w), _)) =
            terminal_size::terminal_size()
        {
            let out = format!("{}: {}", record.level(), record.args());
            writeln!(buf, "{}", textwrap::fill(&out, usize::from(w) - 1))
        } else {
            writeln!(buf, "{}: {}", record.level(), record.args())
        }
    })
    .init();

    let subcommand_name = opt.subcommand_name();
    let res = run(opt).with_context(|| format!("rbw {subcommand_name}"));

    if let Err(e) = res {
        eprintln!("{e:#}");
        std::process::exit(1);
    }
}
