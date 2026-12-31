# Changelog

All notable changes to this project are documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [0.8.2] - 2026-12-31

See [docs/changelogs/v0.8.2.md](docs/changelogs/v0.8.2.md) for details.

### Changed

- Dependency updates: rpassword 8.0.0, ureq 3.6.1 (aws-lc-rs TLS provider), keepass 0.18.14, thiserror 2.0.28, libc 0.2.192 (Unix dev-dependency), serde_json 1.0.158; GitHub Actions rust-cache, install-action v2.91.14, action-gh-release v3.1.1.

### Fixed

- KDBX3 wrong-password opens report `Incorrect key` instead of a padding error (`keepass` 0.18.14, #417).
- `kprun mcp` decodes mixed-case `Content-Encoding: GZIP` and `x-gzip` responses (`ureq` 3.6.1, #1256).

### Security

- Transitive dependency updates fix `zbus` 5.19.2 (RUSTSEC-2026-0724, RUSTSEC-2026-0740) and `zvariant` 5.15.2 (RUSTSEC-2026-0741).

## [0.8.1] - 2026-12-21

See [docs/changelogs/v0.8.1.md](docs/changelogs/v0.8.1.md) for details.

### Changed

- Dependency updates: keepass 0.18.9, serde 1.0.230, serde_json 1.0.157, chrono 0.4.46, rand 0.10.5; GitHub Actions rust-cache, install-action v2.91.6, action-gh-release v3.1.0.
- `Cargo.lock` re-pointed `windows-sys` 0.59.0 → 0.61.2 on five transitive crates on Windows.

### Fixed

- Protected fields placed after `<History>` no longer decrypt garbage (`keepass` 0.18.7, #407).
- Empty `<ExpiryTime/>` timestamps no longer panic on open (`keepass` 0.18.7, #406).

### Security

- Replaces yanked `serde` / `serde_core` / `serde_derive` 1.0.229 with 1.0.230.

## [0.8.0] - 2026-12-05

See [docs/changelogs/v0.8.0.md](docs/changelogs/v0.8.0.md) for details.

### Changed

- MSRV raised from 1.89.0 to 1.100.1 (CI and release toolchains updated accordingly).
- Dependency updates: keepass 0.18.5, sha2 0.11.3, clap 4.6.10, libc 0.2.191 (Unix dev-dependency), which 8.0.7; GitHub Actions install-action, action-gh-release.
- `Vault::save` normalizes KDBX4.0 headers to KDBX4.1 via `keepass::Database::upgrade()` and refuses to downgrade newer KDBX4 minor versions.

### Security

- Transitive dependency updates fix event-listener 5.4.2 (RUSTSEC-2026-0221), rustix 1.1.6 (RUSTSEC-2026-0486), and yanked crates (async-executor 1.14.1, chacha20 0.10.2, pin-project-lite 0.2.19).

## [0.7.7] - 2026-11-23

See [docs/changelogs/v0.7.7.md](docs/changelogs/v0.7.7.md) for details.

### Changed

- Dependency updates: clap 4.6.9, rand 0.10.4, rpassword 7.5.5, zeroize 1.9.2; GitHub Actions install-action, rust-cache.

### Fixed

- Ctrl+C at the master-password prompt restores the terminal (rpassword 7.5.5).

## [0.7.6] - 2026-11-12

See [docs/changelogs/v0.7.6.md](docs/changelogs/v0.7.6.md) for details.

### Changed

- Dependency updates: ureq 3.5.2 (ureq-proto 0.7.1); GitHub Actions install-action, action-gh-release.

### Fixed

- `kprun mcp` accepts an upstream JSON response of exactly 10 MiB (ureq 3.5.2).

## [0.7.5] - 2026-10-26

See [docs/changelogs/v0.7.5.md](docs/changelogs/v0.7.5.md) for details.

### Changed

- MSRV 1.89.0 (keepass 0.15+).
- Dependency updates: keepass 0.17.0, serde, serde_json, ureq 3.5.0, keyring 4.2.0; GitHub Actions.
- `kprun mcp` proxy credentials are percent-decoded (ureq 3.5.0): write a literal `%` as `%25`.

### Fixed

- `kprun delete` no longer corrupts other entries' attachments (keepass 0.17.0).
- `install.ps1` parks a running cargo-installed `kprun.exe` instead of failing.

## [0.7.4] - 2026-10-25

See [docs/changelogs/v0.7.4.md](docs/changelogs/v0.7.4.md) for details.

### Changed

- Dependency updates (`cargo update`), superseding the open dependabot PRs for rand, which, sha2, zeroize, serde.

### Security

- rustls-webpki 0.103.16 (RUSTSEC-2026-0382), webpki-roots and webpki-root-certs 1.0.11 (RUSTSEC-2026-0381, -0383), ctutils 0.4.5 (RUSTSEC-2026-0385). v0.7.3 shipped with the vulnerable versions.

## [0.7.3] - 2026-10-25

See [docs/changelogs/v0.7.3.md](docs/changelogs/v0.7.3.md) for details.

### Changed

- `kprun migrate` stores empty and whitespace-only values instead of skipping them; a `.env` file with only empty values no longer fails (#58).
- Minimum keepass version raised to 0.13.19, the first release that keeps empty custom fields on save→reload (#58).
- Dependency updates: keyring; GitHub Actions.
- Keychain-unavailable errors keep the underlying cause with keyring 4.1.6.
- `kprun mcp` trusts the operating system certificate store for HTTPS (corporate and internal CAs).

### Fixed

- `kprun mcp` answers a `server/discover` probe (MCP 2026-07-28+ clients) with JSON-RPC `-32601` and waits for `initialize` instead of treating the probe as the handshake.
- `kprun doctor` recognizes the agent policy installed globally with `kprun agents install -g` instead of reporting `agents: not configured` (#70).

### Security

- rustls 0.23.46 (RUSTSEC-2026-0346, -0347, -0348, -0349).

## [0.7.2] - 2026-09-25

See [docs/changelogs/v0.7.2.md](docs/changelogs/v0.7.2.md) for details.

### Changed

- Dependency updates: keepass, ureq, clap, thiserror; GitHub Actions.
- Regression tests pinning user-visible behavior across dependency bumps.

### Security

- rustls 0.23.45 (RUSTSEC-2026-0285).

## [0.7.1] - 2026-08-04

See [docs/changelogs/v0.7.1.md](docs/changelogs/v0.7.1.md) for details.

### Changed

- Empty custom-field values now persist through save→reload (keepass-rs).
- Dependency updates: keepass, clap, serde_json; GitHub Actions.

## [0.7.0] - 2026-07-21

See [docs/changelogs/v0.7.0.md](docs/changelogs/v0.7.0.md) for details.

### Added

- `kprun agents` — secrets policy install for Claude Code agents.
- `kprun scan` — heuristic committed-secrets checker.

### Changed

- Documentation improvements: problem statement, CLI reference expansion, and comprehensive command documentation.
- Dependency updates: keepass, clap, which, thiserror, keyring; GitHub Actions.

## [0.6.2] - 2026-07-17

See [docs/changelogs/v0.6.2.md](docs/changelogs/v0.6.2.md) for details.

### Added

- Step-based installer output with fancy and ASCII-only display modes.

## [0.6.1] - 2026-07-17

See [docs/changelogs/v0.6.1.md](docs/changelogs/v0.6.1.md) for details.

### Changed

- Documentation improvements: documented `cargo install --git` installation method.

### Fixed

- `install.ps1` now works correctly under Windows PowerShell 5.1.

## [0.6.0] - 2026-07-16

See [docs/changelogs/v0.6.0.md](docs/changelogs/v0.6.0.md) for details.

### Added

- `kprun migrate` — command to migrate vault entries from legacy password manager exports.
- Comprehensive manual testing guide for all features and workflows.
- Windows update troubleshooting section in the README.

### Changed

- Documentation improvements: clarified master password handling and added migration notes.

### Fixed

- `kprun init --quick` now improves credential visibility in terminal output.

## [0.5.0] - 2026-07-12

See [docs/changelogs/v0.5.0.md](docs/changelogs/v0.5.0.md) for details.

### Added

- `kprun init --quick` — non-interactive onboarding with master password generation and keychain storage.
- `kprun reveal-master` — retrieve stored master password from OS keychain.
- `kprun deinit --delete-vault` — remove vault file and keychain entry.
- `--db` flag on `reveal-master` and `deinit` for non-standard vault paths.

### Changed

- OS keychain account name now derived from lexical path (SHA-256) instead of `fs::canonicalize`.

### Fixed

- Atomic vault creation in `init --quick --force` prevents partial failures.
- Vault file deletion before keychain cleanup in `deinit --delete-vault`.
- Keychain error messages now actionable instead of raw backend strings.

### ⚠️ BREAKING CHANGES

- OS keychain account name changes for Windows vaults and macOS `/tmp` vaults; users must re-run `kprun init`.

## [0.4.3] - 2026-07-11

See [docs/changelogs/v0.4.3.md](docs/changelogs/v0.4.3.md) for details.

### Changed

- Deprecated HTTP+SSE transport now emits warning when used; migrate to Streamable HTTP.

### Fixed

- MCP bridge legacy SSE fallback narrowed to HTTP 404/405 errors only.
- Keyfile unlock error messages clarified for composite keyfile scenarios.

## [0.4.2] - 2026-07-11

See [docs/changelogs/v0.4.2.md](docs/changelogs/v0.4.2.md) for details.

### Changed

- MCP bridge transport abstraction via `McpTransportImpl` trait; SSE buffer optimization.
- Context7 header expectations and legacy POST body forwarding documented.

### Fixed

- MCP bridge shutdown timeout bounds and server-stream cleanup.
- Notifications/initialized message replay on session re-init; response body timeout exemptions.
- MCP-Protocol-Version header negotiation on transport initiation/shutdown.

## [0.4.1] - 2026-07-09

See [docs/changelogs/v0.4.1.md](docs/changelogs/v0.4.1.md) for details.

### Changed

- Core insulation from keepass types via owned newtypes; shared keyring helper extraction.

### Fixed

- DatabaseSaveError matching and VaultKey Debug redaction (password leak prevention).

### Security

- VaultKey Debug impl redacted to prevent master password leakage in logs.

## [0.4.0] - 2026-07-08

See [docs/changelogs/v0.4.0.md](docs/changelogs/v0.4.0.md) for details.

### Added

- Core `vault_id` utility for stable, non-identifying vault digest.

### Security

- Audit log replaces vault path with `db_id` (SHA-256 digest). Hardens MCP transport and Windows ACL enforcement.

## [0.3.1] - 2026-07-07

See [docs/changelogs/v0.3.1.md](docs/changelogs/v0.3.1.md) for details.

### Fixed

- **Security**: block dangerous env var families by prefix to prevent env injection (#49).
- **Security**: resolve CodeQL code scanning alerts (#48).
- `kprun init` now uses Argon2id with 64 MiB KDF parameters (#46).

### Changed

- Documentation clarified that Superpowers workflow skills are invoked manually (#47).

## [0.3.0] - 2026-07-04

See [docs/changelogs/v0.3.0.md](docs/changelogs/v0.3.0.md) for details.

### Added

- `kprun mcp` — stdio↔HTTP bridge for hosted MCP servers with vault-backed auth headers and Streamable HTTP (#25).
- `{{FIELD}}` template substitution and non-interactive vault unlock for automation.

### Changed

- README documents `kprun mcp` bridge and transport options.

### Fixed

- MCP GET stream session re-init, JSON-RPC duplicate error frames, SSE reader error logging.

### Security

- `keepass` bumped to 0.13.11, fixing `quick-xml` advisories RUSTSEC-2026-0194/0195.

## [0.2.4] - 2026-06-28

See [docs/changelogs/v0.2.4.md](docs/changelogs/v0.2.4.md) for details.

### Changed

- README scripts and automation documentation.

### Fixed

- Integration tests require `test-hooks` feature to avoid hang on `cargo test --all`.
- Duplicate `license-file` manifest warning removed.

## [0.2.3] - 2026-06-26

See [docs/changelogs/v0.2.3.md](docs/changelogs/v0.2.3.md) for details.

### Added

- README section on OpenRouter coding agents.

### Changed

- Code simplification across CLI and core: unified unlock paths, DRY command helpers, import refactor; no CLI behavior change.

### Fixed

- Legacy KDBX4.0 vaults normalized before save.

## [0.2.2] - 2026-06-24

See [docs/changelogs/v0.2.2.md](docs/changelogs/v0.2.2.md) for details.

### Added

- CLI option help text; `doctor --mcp` accepts child command after `--`; dotenv import docs; README demo GIF.

### Changed

- `.gitignore` tracks demo GIF and alternate Cargo target dirs.

## [0.2.1] - 2026-06-24

See [docs/changelogs/v0.2.1.md](docs/changelogs/v0.2.1.md) for details.

### Added

- CLI polish: ASCII banner, subcommand help text, success confirmations, guided `init`, empty `list` hint; minisign public key in installers.

### Changed

- Interactive stderr UX for vault management; banner suppressed for `run` and machine-readable modes.

## [0.2.0] - 2026-06-24

See [docs/changelogs/v0.2.0.md](docs/changelogs/v0.2.0.md) for details.

### Added

- Security hardening: owner-only file permissions, protected KeePass fields, `kprun deinit`, `kprun run --clean-env`, dangerous env injection blocklist, minisign-signed releases.

### Changed

- **BREAKING:** per-vault OS keychain keying and 12-character minimum master password on new vaults; supply-chain pinning and signed checksums.

### Fixed

- Parse error sanitization, pipe password warning, export reveal-to-file warning, dotenv round-trip quoting.

## [0.1.2] - 2026-06-23

See [docs/changelogs/v0.1.2.md](docs/changelogs/v0.1.2.md) for details.

### Added

- Post-MVP core hardening: `test-hooks` feature flag, `OpenMode` write guards, inject collision warnings, sorted `list` field names.

### Fixed

- Single unlock on `--no-store` write commands; whitespace trimming on dotenv import.

### Changed

- `database_mut` narrowed to `pub(crate)`; CI tests run with `--all-features`.

## [0.1.1] - 2026-06-23

See [docs/changelogs/v0.1.1.md](docs/changelogs/v0.1.1.md) for details.

### Added

- Release workflow (`/prepare-release` skill, changelog files, CI validate + publish), repo hygiene (LICENSE, SECURITY, Dependabot, templates), and `cargo audit` CI job.

### Fixed

- Integration test unlock determinism when OS keyring has a stored master password.

### Changed

- GitHub Actions dependency bumps (checkout, download-artifact, upload-artifact, action-gh-release).

## [0.1.0] - 2026-06-23

See [docs/changelogs/v0.1.0.md](docs/changelogs/v0.1.0.md) for details.

### Added

- Initial public release: KeePass-backed local secrets injector with per-process env injection, full vault management CLI, MCP-safe stdio, install scripts, and cross-platform CI/release assets.

### Fixed

- Dotenv import guard, keyring fallback, CI PowerShell escaping.

### Changed

- MSRV 1.88.0.
