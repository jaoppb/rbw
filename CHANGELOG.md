# Changelog

## [Unreleased]

## [1.16.1] - 2026-12-24

### If you used v1.16.0

Do this in order:

1. Upgrade to v1.16.1.
2. Until step 3 is done, do not save an affected entry in an official
   Bitwarden client. Affected entries are those that `migrate keys`, `add` or
   `generate` of v1.16.0 wrote, and entries with a per-item key that were edited
   with `rbw edit`. Official clients hide their URIs, and saving such an entry
   there deletes them from the server.
3. Run `rbw migrate keys --dry-run` to see what will change, then
   `rbw migrate keys`. It restores URI checksums and makes attachments readable
   again. It also gives a per-item key to every other entry that has none.
   Entries in the trash are skipped, so restore them first.
4. Recover passkeys, password revision dates and autofill settings from a backup
   or export made before the loss. rbw cannot restore them.

URIs that an official client already deleted cannot be computed again.

### Fixed

* **v1.16.0 `rbw migrate keys` deleted data and left attachments unreadable.**
  It removed passkeys, URI checksums, the password revision date and the
  autofill setting of the login entries it migrated, and left their attachments
  under the wrong key. It now keeps every field of the entry, including ones
  rbw does not use, and moves attachments to the new per-item key. A file that
  has no key of its own is re-encrypted and uploaded again, under a new
  attachment id. An entry with an attachment that cannot be opened, or one
  without a per-item key that has a wrong URI checksum, is left unchanged and
  reported. Running it again repairs what v1.16.0 left behind (#61).
* **`rbw edit` and `rbw ssh rotate` no longer delete data rbw does not use.**
  In v1.16.0 and earlier they saved only the fields rbw knows, so editing a
  login deleted its passkeys, password revision date and autofill setting
  (#63).
* `rbw edit` now syncs first, and saves nothing if the entry is changed on the
  server while you are editing it. It used to overwrite newer changes from a
  stale local copy (#63).
* `rbw edit` adds a password history entry only when the password changes, and
  sends nothing to the server when neither the password nor the notes changed
  (#63).
* `rbw add` and `rbw generate` now send URI checksums, and `rbw edit` keeps
  them and fills in missing ones. A wrong checksum is reported and left as it
  is (#61).
* The local vault cache now stores URI checksums, which older versions cannot
  read: run `rbw purge` when downgrading (#61).
* The release workflow now passes the tag to `tools release notes` as a
  positional argument, so the GitHub release is created (#57).
* The release workflow's asset publish job now sets `GH_REPO`, so `gh` can
  upload assets and publish the release without a repository checkout (#59).

### Removed

* Dropped the Intel macOS (`x86_64-apple-darwin`) release binary and the
  `x86_64-darwin` flake system, since Nix no longer ships an installer for it
  (#57).

## [1.16.0] - 2026-12-13

### Added

* `rbw-agent` now supports signing with `ssh-mldsa44-ed25519` and ECDSA
  (`ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384`, `ecdsa-sha2-nistp521`) SSH
  keys, and skips/rejects unsupported `ssh-dss` and `sk-*` keys (#30).
* `rbw add` and `rbw generate` now generate a per-item symmetric encryption
  `key` for newly created entries (#27).
* Added `rbw migrate keys [--dry-run]` to migrate existing entries without a
  per-item `key` to use per-item encryption keys (#27).
* Added `SshKey` (`type: 5`) write support to the API client (camelCase
  `sshKey` payloads, type derived from the entry, `200`/`201`/`204` accepted),
  preserved `reprompt`, `favorite`, and `collectionIds` on `PUT /ciphers/{id}`,
  and persisted item `creationDate`/`revisionDate` timestamps on synced
  entries (#31).
* Added `rbw ssh generate` and `rbw ssh import` to create personal `SSH Key`
  vault items. `generate` defaults to `ssh-mldsa44-ed25519` (also
  `ed25519`, `ecdsa-p256`/`p384`/`p521`, and `rsa` with `--bits`, default
  4096); `import` reads OpenSSH private keys (prompting via `pinentry` for
  passphrases) and rejects `ssh-dss`, `sk-*`, and certificates. Both print
  only the public key to stdout (#32).
* Added `rbw ssh list`, `rbw ssh inspect`, and `rbw ssh audit`. They only
  decrypt non-sensitive metadata (never `private_key` or hidden custom
  fields), so they do not trigger master password reprompts and never print
  private keys. `audit` flags `ssh-dss`, RSA keys below 3072 bits, and
  unparseable keys, supports `--max-age <days>` (using `rotated_at`, then
  `creationDate`, then `revisionDate`, with fractional-second and offset
  RFC 3339 parsing) and `--strict` (#33).
* Added `rbw ssh rotate` to replace an SSH key in place on a personal or
  organization item, keeping its folder, collections, per-item key, reprompt
  setting, favorite, custom fields (hidden ones stay encrypted verbatim) and
  notes. It appends the old fingerprint and UTC date to the notes, sets a
  `rotated_at` custom field, confirms on a terminal (or requires `--yes`),
  syncs before and after confirming and aborts if the entry changed, keeps the
  algorithm (upgrading RSA below 3072 bits to 4096; `ssh-dss` and unparseable
  keys need `--algorithm`), and prints only the new public key (#37).
* Added `protocol::Action::Reprompt` so `rbw-agent` enforces master password
  reprompt for a whole entry without decrypting its secrets (#37).

### Changed

* Replaced unmaintained `humantime` dependency with a standard-library UTC
  RFC 3339 timestamp formatter (#15).
* Replaced unmaintained `daemonize` dependency with a local Unix daemonization
  helper using `libc` and `rustix` (#15).
* Replaced `ssh-agent-lib` with an in-repo read-only SSH agent wire protocol
  handler on `ssh-key` 0.7 and `rsa` 0.10, upgraded RustCrypto crates, bumped
  MSRV to Rust 1.89, and resolved the remaining ignored RustSec advisories
  (#24).
* Blocking API calls (`add`, `edit`, `remove`, folders, token refresh) now send
  the client certificate, `User-Agent`, and `Bitwarden-*` headers like the
  async client (#31).

### Fixed

* The `tag-release` workflow no longer fails at startup: its `release` job
  now grants `contents: write` to the called `release.yml` workflow (#53).
* `rbw-agent` now loads the keys of organizations created or joined after
  unlock (and drops removed ones) on `rbw sync`, so their items decrypt
  without `rbw lock` and `rbw unlock` (#48).
* The `ssh-mldsa44-ed25519` agent interop test no longer depends on the
  system OpenSSH (which broke on macOS): the devShell now provides OpenSSH
  10.6p2 and the test requires it (#51).
* `rbw list`, `rbw get`, `rbw search`, `rbw code`, `rbw edit`, and
  `rbw history` now warn and skip undecryptable vault entries (or fall back
  on undecryptable folders and custom fields) instead of aborting the entire
  command (#26).
* `rbw edit` now encrypts updated fields using the item's per-entry `key` and
  preserves `key` in `PUT /ciphers/{id}` requests (#3).
* Redacted plaintext secrets from `Action`/`Response` `Debug` output and
  `rbw-agent` socket parse errors, wrapped decrypted SSH private keys in
  `Zeroizing`, skipped corrupt SSH key entries with warnings, and released the
  agent `State` mutex during `pinentry` reprompts (#24).
* Documented the investigation into GitHub Actions workflows not running on
  this repository after 2026-12-10 (#46).

## [1.15.0] - 2025-12-31

### Added

* Added support for `rbw get --field=private_key` for ssh key entries (#291).
* Added support for `rbw list --field=type` (Antoine Carnec, #283).
* `rbw list --raw` and `rbw search --raw` now also include entry uris (#279).

### Changed

* `rbw search` no longer searches hidden fields (#303).
* `ptrace` and core dumps are now also disabled on macos (Antoine Carnec,
  #300).
* Adjusted metadata to allow installation via `cargo binstall` (GideonBear, #275).
* More accurate shell completion for the `--field` option (Tin Lai, #287).

### Fixed

* `rbw list` and `rbw search` no longer trigger master password reprompt on
  entries with hidden fields (#303).
* `rbw unlocked` now ensures that the agent it is talking to is the correct
  version, even though it doesn't launch a new one (#276).
* A few improvements around pinentry protocol error parsing, to make logs
  more readable.

## [1.14.1] - 2025-09-01

### Added

* Basic shell completion for powershell, elvish, nushell, and fig (#271,
  jasonxue)

### Fixed

* TOTP entries with weak keys are supported again (#272, Maksim Karelov)
* Master password reprompt is no longer triggered for unrelated entries.
  (#268)
* Master password reprompt is always triggered even if no sync has happened.
* `rbw get` with a URL query can now return entries with multiple different
  URLs configured.

## [1.14.0] - 2025-08-24

### Added

* Steam Guard TOTP secrets are now supported. (#250, nikp123)
* SSH Key vault entries are now supported. (#252, Peter Kaplan)
* Master Password Reprompt is now supported.
* `rbw list` and `rbw search` now have a `--raw` option similar to `rbw get`.
* Shell completion now allows autocompleting of entry names, usernames, and
  folders. (#245, Patrick Lenihan)
* Added functionality to allow `rbw` to also act as an SSH agent by setting
  `SSH_AUTH_SOCK` appropriately. (#262, Peter Kaplan)

### Changed

* The `--clipboard` option now has a short alias of `-c`. (#258, Kedap)
* Sped up `rbw list` and `rbw search` by only decrypting fields that will
  actually be displayed.
* `rbw search` now displays results in the same format as `rbw list`, for
  consistency and easier parsing.

### Fixed

* We now automatically remove spaces from TOTP secrets, to handle different
  formatting or copy/pasting issues. (#247, foudil)
* If we create a new directory (for cache, sockets, etc), we now always
  ensure that its permissions are set correctly.
* `git-credential-rbw` now supports git's `credential.useHttpPath`. (#244,
  FoxAmes)
* `identity_url`, `ui_url`, and `notifications_url` are now set properly when
  configuring the `base_url` to be `https://api.bitwarden.eu`.
* `rbw search` now also searches configured URIs in entries.
* All subcommands which select a single entry are now consistent in how they
  allow the entry to be specified.
* Fixed some inconsistencies in how entries are selected when they have the
  same name but some entries have no username specified.
* Always write a pidfile for the agent even if it is not being daemonized, to
  allow running the agent manually during debugging.
* `rbw get` and `rbw search` now correctly return entries whose names are
  UUIDs.
* Email 2FA on the official Bitwarden server should now work again.

## [1.13.2] - 2025-01-06

### Fixed

* Try another clipboard backend to try to fix cross platform issues. (Mag
  Mell, #226)
* `rbw unlocked` no longer starts the agent if it isn't running. (#223)
* The cardholder_name field is now correctly populated for card entries.
  (#204)
* Fix ip address url matching when using the domain match type. (#211)
* Make the behavior of matching urls with no paths when using the exact match
  type more consistent. (#211)

## [1.13.1] - 2024-12-27

### Fixed

* Moved clipboard support to a (default-enabled) feature, since not all
  platforms support it (disabling this feature should allow Android builds to
  work again).

## [1.13.0] - 2024-12-26

### Fixed

* Fix preventing the password type selectors in `rbw generate` from being
  used together. (antecrescent, #198)
* Fix `--clipboard` on Wayland (Maksim Karelov, #192)
* Fix parsing vaults with entries that have non-null field types (Tin Lai, #212)
* Fix lock timeout being reset when checking version (aeber, #216)
* Update API request headers to pass new stricter validation on the official
  bitwarden.com server (Davide Laezza, #219)
* Make it possible to start the rbw agent process from a graphical session and
  then access it over SSH (Wim de With, #221)

## [1.12.1] - 2024-07-28

### Fixed

* Fix decrypting folder names of entries with individual item encryption keys.

## [1.12.0] - 2024-07-28

*NOTE: If you were affected by issue #163 (getting messages like `failed to
decrypt encrypted secret: invalid mac` when doing any operations on your
vault), you will need to `rbw sync` after upgrading in order to update your
local vault with the necessary new data.*

### Fixed

* Support decrypting entries encrypted with invididual item encryption keys,
  which are now generated by default from the official Bitwarden clients.
  (#163)
* Correctly handle lowercased and padded base32 TOTP secrets. (owl, #189)
* Make locking agent memory to RAM optional, since it appears to not always
  be available. (#143)

## [1.11.1] - 2024-06-26

### Fixed

* Updated the prelogin API endpoint to use the identity API instead of the
  base API, to correspond with upcoming changes to the official Bitwarden
  server (see <https://github.com/bitwarden/server/pull/4206>)

## [1.11.0] - 2024-06-20

### Added

* Support SSO login. (dezeroku, #174)
* Added `rbw search`, which finds and displays the name of entries matching a
  given search term.
* Added `--ignorecase` as an option to several subcommands. (Maximilian
  Götsch, #164)
* The JSON output given by `--raw` now also includes the field type.

### Fixed

* Fixed the client id used when logging in, which was causing problems with
  the official Bitwarden server. (Merlin Marek, #186)
* Reworked `rbw-pinentry-keyring` to support passwords with spaces and 2fa
  codes. (Henk van Maanen, #178)
* Try less hard to parse input as a url (so that using `rbw get` on an entry
  name containing a `:` works as expected).

## [1.10.2] - 2024-05-20

### Fixed

* Fix logging into the official Bitwarden server due to changes on their end
  (Gabriel Górski, #175)

## [1.10.1] - 2024-05-08

### Added

* `rbw code` supports TOTP codes which use a SHA256 or SHA512 hash (Jonas, #172)

### Fixed

* Fix `rbw code` searching by UUID (Robert Günzler, #169)

## [1.10.0] - 2024-04-20

### Added

* `rbw get` now supports searching by URL as well (proxict, #132)
* `rbw code` now supports `--clipboard`, and has an alias of `rbw totp` (#127)

### Changed

* Set a user agent for all API calls, not just logging in (#165)

### Fixed

* Also create runtime directories when running with `--no-daemonize` (Wim de
  With, #155)
* Fix builds on NetBSD (#105)
* Fix logging in when the configured email address differs in case from the
  email address used when registering (#158)
* Fix editing passwords inadvertently clearing custom field values (#142)

## [1.9.0] - 2024-01-01

### Added

* Secure notes can now be edited (Tin Lai, #137)
* Piping passwords to `rbw edit` is now possible (Tin Lai, #138)

### Fixed

* More consistent behavior from `rbw get --field`, and fix some panics (Jörg
  Thalheim, #131)
* Fix handling of pinentry EOF (Jörg Thalheim, #140)
* Pass a user agent header to fix logging into the official bitwarden server
  (Maksim Karelov, #151)
* Support the official bitwarden.eu server (Edvin Åkerfeldt, #152)

## [1.8.3] - 2023-07-20

### Fixed

* Fixed running on linux without an X11 context available. (Benjamin Jacobs,
  #126)

## [1.8.2] - 2023-07-19

### Fixed

* Fixed several issues with notification-based background syncing, it should
  be much more reliable now.

## [1.8.1] - 2023-07-18

### Fixed

* `rbw config set notifications_url` now actually works

## [1.8.0] - 2023-07-18

### Added

* `rbw get --clipboard` to copy the result to the clipboard instead of
  displaying it on stdout. (eatradish, #120)
* Background syncing now additionally happens when the server notifies the
  agent of password updates, instead of needing to wait for the
  `sync_interval` timer. (Bernd Schoolman, #115)
* New helper script `rbw-pinentry-keyring` which can be used as an alternate
  pinentry program (via `rbw config set pinentry rbw-pinentry-keyring`) to
  automatically read the master password from the system keyring. Currently
  only supports the Gnome keyring via `secret-tool`. (Kai Frische, #122)
* Yubikeys in OTP mode are now supported for logging into a Bitwarden server.
  (troyready, #123)

### Fixed

* Better error reporting when `rbw login` or `rbw register` fail.

## [1.7.1] - 2023-03-27

### Fixed

* argon2 actually works now (#113, Bernd Schoolmann)

## [1.7.0] - 2023-03-25

### Added

* `rbw` now automatically syncs the database from the server at a specified
  interval while it is running. This defaults to once an hour, but is
  configurable via the `sync_interval` option
* Email 2FA is now supported (#111, René 'Necoro' Neumann)
* argon2 KDF is now supported (#109, Bernd Schoolmann)

### Fixed

* `rbw --version` now works again

## [1.6.0] - 2023-03-09

### Added

* `rbw get` now supports a `--raw` option to display the entire contents of
  the entry in JSON format (#97, classabbyamp)

## [1.5.0] - 2023-02-18

### Added

* Support for authenticating to self-hosted Bitwarden servers using client
  certificates (#92, Filipe Pina)
* Support multiple independent profiles via the `RBW_PROFILE` environment
  variable (#93, Skia)
* Add `rbw get --field` (#95, Jericho Keyne)

### Fixed

* Don't panic when not all stdout is read (#82, witcher)
* Fixed duplicated alias names in help output (#46)

## [1.4.3] - 2022-02-10

### Fixed

* Restored packaged scripts to the crate bundle, since they are used by some
  downstream packages (no functional changes) (#81)

## [1.4.2] - 2022-02-10

### Changed

* Device id is now stored in a separate file in the local data directory
  instead of as part of the config (#74)

### Fixed

* Fix api renaming in official bitwarden server (#80)

## [1.4.1] - 2021-10-28

### Added

* `bin/git-credential-rbw` to be used as a
  [git credential helper](https://git-scm.com/docs/gitcredentials#_custom_helpers)
  (#41, xPMo)

### Changed

* Also disable swap and viminfo files when using `EDITOR=nvim` (#70, Dophin2009)

### Fixed

* Properly handle a couple folder name edge cases in `bin/rbw-fzf` (#66,
  mattalexx)
* Support passing command line arguments via `EDITOR`/`VISUAL` (#61, xPMo)

## [1.4.0] - 2021-10-27

### Fixed

* Add `rbw register` to allow `rbw` to work with the official Bitwarden server
  again - see the README for details (#71)

## [1.3.0] - 2021-07-05

### Changed

* Use the system's native TLS certificate store when making HTTP requests.

### Fixed

* Correctly handle TOTP secret strings that copy with spaces (#56, TamasBarta, niki-on-github)

## [1.2.0] - 2021-04-18

### Added

* Shell completion for bash, zsh, and fish (#18)

### Changed

* Prebuilt binaries are now statically linked using musl, to prevent glibc
  version issues once and for all (#47)
* Standardize on RustCrypto in preference to ring or openssl

### Fixed

* `rbw generate` can now choose the same character more than once (#54, rjc)
* Improved handling of password history for entries with no password (#51/#53,
  simias)
* Fix configuring base_url with a trailing slash when using a self-hosted
  version of the official bitwarden server (#49, phylor)

## [1.1.2] - 2021-03-06

### Fixed

* Send warnings about failure to disable PTRACE_ATTACH to the agent logs rather
  than stderr

## [1.1.1] - 2021-03-05

### Fixed

* Fix non-Linux platforms (#44, rjc)

## [1.1.0] - 2021-03-02

### Added

* You can now `rbw config set pinentry pinentry-curses` to change the pinentry
  program used by `rbw` (#39, djmattyg007)

### Changed

* On Linux, the `rbw-agent` process can no longer be attached to by debuggers,
  and no longer produces core dumps (#42, oranenj)
* Suggest rotating the user's encryption key if we see an old cipherstring type
  (#40, rjc)
* Prefer the value of `$VISUAL` when trying to find an editor to run, before
  falling back to `$EDITOR` (#43, rjc)

## [1.0.0] - 2021-02-21

### Added

* Clarified the maintenance policy for this project in the README

### Fixed

* Stop hardcoding /tmp when using the fallback runtime directory (#37, pschmitt)
* Fix `rbw edit` clearing the match detection setting for websites associated
  with the edited password (#34, AdmiralNemo)
  * Note that you will need to `rbw sync` after upgrading and before running
    `rbw edit` in order to correctly update the local database.

## [0.5.2] - 2020-12-02

### Fixed

* `rbw` should once again be usable on systems with glibc-2.28 (such as Debian
  stable).

## [0.5.1] - 2020-12-02

### Fixed

* `rbw code` now always displays the correct number of digits. (#25, Tyilo)
* TOTP secrets can now also be supplied as `otpauth` urls.
* Logging into bitwarden.com with 2fa enabled now works again.

## [0.5.0] - 2020-10-12

### Added

* Add support for cipherstring type 6 (fixes some vaults using an older format
  for organizations data). (Jake Swenson)
* `rbw get --full` now displays URIs, TOTP secrets, and custom fields.
* Add `rbw code` for generating TOTP codes based on secrets stored in
  Bitwarden.
* Add `rbw unlocked` which will exit with success if the agent is unlocked and
  failure if the agent is locked.

### Fixed

* Don't display deleted items (#22, GnunuX)

## [0.4.6] - 2020-07-11

### Fixed

* Login passwords containing a `%` now work properly (albakham).

## [0.4.5] - 2020-07-11

### Fixed

* The pinentry window now no longer times out.

## [0.4.4] - 2020-06-23

### Fixed

* Fix regression in `rbw get` when not specifying a folder.

## [0.4.3] - 2020-06-23

### Added

* `rbw get` now accepts a `--folder` option to pick the folder to search in.

### Changed

* `rbw get --full` now also includes the username. (Jarkko Oranen)

### Fixed

* `rbw` should now be usable on systems with glibc-2.28 (such as Debian
  stable). (incredible-machine)

## [0.4.2] - 2020-05-30

### Fixed

* `rbw` now no longer requires the `XDG_RUNTIME_DIR` environment variable to be
  set.

## [0.4.1] - 2020-05-28

### Fixed

* More improved error messages.

## [0.4.0] - 2020-05-28

### Added

* Authenticator-based two-step login is now supported.

### Fixed

* Correctly handle password retries when entering an invalid password on the
  official Bitwarden server.
* Fix hang when giving an empty string to pinentry.
* The error message from the server is now shown when logging in fails.

## [0.3.5] - 2020-05-25

### Fixed

* Terminal-based pinentry methods should now work correctly (Glandos).
* Further error message improvements.

## [0.3.4] - 2020-05-24

### Fixed

* Handle edge case where a URI entry is set for a cipher but that entry has a
  null URI string (Adrien CLERC).

## [0.3.3] - 2020-05-23

### Fixed

* Set the correct default lock timeout when first creating the config file.
* Add a more useful error when `rbw` is run without being configured first.
* Don't throw an error when attempting to configure the base url before
  configuring the email.
* More improvements to error output.

## [0.3.2] - 2020-05-23

### Fixed

* Improve warning and error output a bit.

## [0.3.1] - 2020-05-23

### Fixed

* Fix option parsing for `rbw list --fields` and `rbw <add|generate> --uri`
  which was inadvertently broken in the previous release.

## [0.3.0] - 2020-05-22

### Fixed

* Better error message if the agent fails to start after daemonizing.
* Always automatically upgrade rbw-agent on new releases.
* Changing configuration now automatically drops in-memory keys (this should
  avoid errors when switching between different servers or accounts).
* Disallow setting `lock_timeout` to `0`, since this will cause the agent to
  immediately drop the decrypted keys before they can be used for decryption,
  even within a single run of the `rbw` client.

## [0.2.2] - 2020-05-17

### Fixed

* Fix syncing from the official Bitwarden server (thanks the_fdw).

### Added

* Added a couple example scripts to the repository for searching using fzf and
  rofi. Contributions and improvements welcome!

## [0.2.1] - 2020-05-03

### Fixed

* Properly maintain folder and URIs when editing an entry.

## [0.2.0] - 2020-05-03

### Added

* Multi-server support - you can now switch between multiple different
  bitwarden servers with `rbw config set base_url` without needing to
  redownload the password database each time.
* `rbw config unset` to reset configuration items back to the default
* `rbw list` and `rbw get` now support card, identity, and secure note entry
  types

### Fixed

* `rbw` is now able to decrypt secrets from organizations you are a member of.
* `rbw stop-agent` now waits for the agent to exit before returning.

### Changed

* Move to the `ring` crate for a bunch of the cryptographic functionality.
* The agent protocol is now versioned, to allow for seamless updates.

## [0.1.1] - 2020-05-01

### Fixed

* Some packaging changes.

## [0.1.0] - 2020-04-20

### Added

* Initial release

[Unreleased]: https://github.com/jaoppb/rbw/compare/v1.16.1...HEAD
[1.16.1]: https://github.com/jaoppb/rbw/compare/v1.16.0...v1.16.1
[1.16.0]: https://github.com/jaoppb/rbw/compare/v1.15.0...v1.16.0
[1.15.0]: https://github.com/doy/rbw/releases/tag/1.15.0
