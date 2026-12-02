# Changelog

All notable changes to this project will be documented in this file.

The format is based on Keep a Changelog, and this project adheres to Semantic
Versioning.

## [Unreleased]

## [0.5.1] - 2026-12-02

### Changed

- Update CLI and runtime dependencies while retaining Rust 1.89 support.

## [0.5.0] - 2026-10-02

### Changed

- Normalize configuration paths before persistence so symlink aliases share the
  same lock and atomic replacement target.
- Expose reusable import planning and revision-checked application APIs, bound
  to their source configuration and avoiding writes for empty plans; keep import
  presentation and agent querying in the CLI.
- Add public per-agent inspection with independent availability, protocol-error,
  and timeout results. Enforce a total per-agent deadline across connection and
  full-frame I/O, and classify truncated response frames as protocol errors.
- Expose reusable management APIs for agents and keys, including socket and
  key-metadata updates that preserve unrelated TOML formatting and support
  revision-checked metadata updates.
- Serialize configuration writes with a process lock, add revision-checked
  saves, and migrate agent/key mutations and agent imports to transactional
  updates.

## [0.4.0] - 2026-09-25

### Added

- Add terminal-width-aware table output by default and JSON, YAML, TOML, and
  compatible TSV exports to `kmux keys`.
- Add shell completion generation for Bash, Zsh, Fish, Elvish, and PowerShell.
- Preserve comments and formatting when mutating an existing TOML configuration.

## [0.3.0] - 2026-09-20

### Changed

- Authorize every matching identity from one upstream agent for filtered command
  execution, instead of interactively reducing the set to one key.
- Add `--select` for interactive subset selection and use `MultiSelect` for
  ambiguous unfiltered interactive execution.

### Documentation

- Document coding agents and harnesses as a filtered `SSH_AUTH_SOCK` use case,
  including kmux's non-sandbox limitation.

## [0.2.0] - 2026-09-20

### Changed

- Add atomic CLI configuration management with `init`, `agent add/remove`, and
  `key add/remove`.
- Make TOML the default format for generated configuration snippets while
  retaining YAML and JSON support.
- Allow filtered command execution without scopes through
  `kmux [FILTERS] [--] COMMAND...`.
- Add reusable key filters for scopes, comments, aliases, fingerprints, tags,
  and agents.
- Allow configured keys without scopes while preserving filtered SSH-agent
  isolation.
- Persist public identities imported by `kmux import agent`, with dry-run and
  explicit snippet output modes.
- Allow `kmux keys` to filter configured keys with the same reusable selection
  filters as command execution.
- Expand user documentation and public Rust API Rustdocs, enforced by CI.
- Format project Markdown with dprint and verify it in CI.

## [0.1.0] - 2026-09-19

### Added

- MIT licensing, contributor guidance, and release documentation.
- Automated release infrastructure for crates.io, Linux tarballs, and Debian
  packages.
- Core domain model for SSH identities, fingerprints, agents, scopes, and key
  catalogs.
- Deterministic exact-or-descendant scope matching with validation and unit
  tests.
- Read-only configuration loading for YAML, JSON, and TOML with static
  validation.
- Unix-socket upstream SSH agent identity discovery with bounded protocol
  framing.
- Filtered proxy policy that blocks unselected signatures and mutable or unknown
  operations.
- Runtime upstream diagnostics through `kmux doctor`.
- Candidate resolution with interactive selection and non-interactive ambiguity
  errors.
- Public identity import snippets through `kmux import agent`.
- Structured JSON logging controlled by `KMUX_LOG` or `RUST_LOG`.
- Signal-aware `exec` cleanup and proxy, CLI, and OpenSSH integration coverage.
- GitHub Actions validation for formatting, Clippy, and tests on Linux.

### Changed

- CI validates documentation, publishable package metadata, and RustSec
  advisories.
- Replace the deprecated YAML parser with `serde-saphyr` and enforce strict YAML
  configuration parsing and a 1 MiB file limit.
- Added usage, configuration, and security documentation for the pre-release
  CLI.
- Version reusable agent skills alongside project instructions and prompts.
- Split CLI parsing and command orchestration into focused functional modules.
- Only query upstream agents referenced by the requested scope.
- Include derived parent scopes in `kmux scopes` and improve import alias
  suggestions from public comments.
- Track active proxy connections so shutdown closes downstream and upstream
  workers before socket removal.
- Harden proxy shutdown for stalled upstream responses, use private
  runtime-directory fallbacks, and forward child signals through safe Rust APIs.
- Use bounded `serde-saphyr` parsing, per-execution runtime directories, and
  structurally validate `session-bind@openssh.com` requests before forwarding.
- Sanitize untrusted SSH-agent comments in terminal selection output and
  validate generated import snippets in every supported format.
