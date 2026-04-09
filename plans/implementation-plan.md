# stfu — Implementation Plan

> Your secrets deserve silence.

A Rust reimplementation of [psst](https://github.com/Michaelliv/psst) — an AI-native secrets manager where agents use secrets without seeing them.

## Architecture Overview

stfu mirrors psst's architecture, rewritten in idiomatic Rust:

```
src/
├── main.rs              # CLI entry point, argument parsing
├── lib.rs               # Public library API (SDK)
├── vault/
│   ├── mod.rs           # Vault struct: open, unlock, CRUD, history, rollback
│   ├── crypto.rs        # AES-256-GCM encrypt/decrypt, key derivation
│   ├── database.rs      # SQLite schema & queries via rusqlite
│   └── keychain.rs      # OS keychain (macOS security, Linux secret-tool, Windows cmdkey)
├── commands/
│   ├── mod.rs           # Re-exports
│   ├── common.rs        # getUnlockedVault helper
│   ├── init.rs          # `stfu init`
│   ├── set.rs           # `stfu set`
│   ├── get.rs           # `stfu get`
│   ├── list.rs          # `stfu list`
│   ├── rm.rs            # `stfu rm`
│   ├── import.rs        # `stfu import`
│   ├── export.rs        # `stfu export`
│   ├── exec.rs          # `stfu SECRET -- cmd` (specific secrets)
│   ├── run.rs           # `stfu run cmd` (all secrets)
│   ├── scan.rs          # `stfu scan`
│   ├── history.rs       # `stfu history`
│   ├── rollback.rs      # `stfu rollback`
│   ├── tag.rs           # `stfu tag / untag`
│   └── list_envs.rs     # `stfu list envs`
└── utils/
    ├── mod.rs           # Re-exports
    ├── exit_codes.rs    # Semantic exit codes
    ├── output.rs        # OutputOptions, colored output helpers
    └── input.rs         # Password/secret reading from TTY/stdin
```

## Key Crates

| Crate | Purpose |
|-------|---------|
| `clap` | Not used — manual arg parsing to match psst's style |
| `rusqlite` (bundled) | SQLite database |
| `aes-gcm` | AES-256-GCM encryption |
| `sha2` | SHA-256 key derivation |
| `base64` | Key encoding |
| `rand` | Random IV/key generation |
| `serde` / `serde_json` | JSON output |
| `colored` | Terminal colors (like chalk) |
| `rpassword` | Hidden password input |

## Implementation Checklist

### Phase 1: Project Setup
- [x] Initialize Cargo project with dependencies
- [x] Create module structure

### Phase 2: Core Vault
- [x] `vault/crypto.rs` — AES-256-GCM encrypt/decrypt, keyToBuffer
- [x] `vault/database.rs` — SQLite open, schema init, migrations
- [x] `vault/keychain.rs` — OS keychain store/get/check, generateKey
- [x] `vault/mod.rs` — Vault struct with all methods (set, get, list, tags, history, rollback, etc.)

### Phase 3: Utilities
- [x] `utils/exit_codes.rs` — Exit code constants
- [x] `utils/output.rs` — OutputOptions struct, colored helpers
- [x] `utils/input.rs` — readSecretValue, readStdin

### Phase 4: Commands
- [x] `commands/common.rs` — get_unlocked_vault helper
- [x] `commands/init.rs` — Create vault
- [x] `commands/set.rs` — Set secret
- [x] `commands/get.rs` — Get secret value
- [x] `commands/list.rs` — List secrets
- [x] `commands/rm.rs` — Remove secret
- [x] `commands/import.rs` — Import from .env/stdin/env vars
- [x] `commands/export.rs` — Export to stdout/.env file
- [x] `commands/exec.rs` — Run command with specific secrets + env var expansion + output masking
- [x] `commands/run.rs` — Run command with all secrets
- [x] `commands/scan.rs` — Scan files for leaked secrets
- [x] `commands/history.rs` — Show version history
- [x] `commands/rollback.rs` — Restore to version N
- [x] `commands/tag.rs` — Add/remove tags
- [x] `commands/list_envs.rs` — List environments

### Phase 5: CLI Entry Point
- [x] `main.rs` — Arg parsing, global flags, command dispatch (matching psst's exact CLI)
- [x] `lib.rs` — Public SDK API

### Phase 6: Tests
- [x] Vault crypto tests (encrypt/decrypt round-trip, key derivation) — 10 tests
- [x] Vault integration tests (set/get/list/rm/tags/history/rollback) — 20 tests
- [x] Import/export tests (parse .env, escaping) — 11 tests
- [x] Exec tests (env var expansion, output masking) — 8 tests
- [x] Keychain tests — 1 test
- **Total: 50 tests passing**

### Phase 7: Documentation
- [x] README.md with usage matching psst
- [x] .gitignore for Rust

## Security Model (matching psst)
- AES-256-GCM encryption at rest
- Encryption key in OS keychain (macOS Keychain, Linux libsecret, Windows Credential Manager)
- STFU_PASSWORD env var fallback for CI/headless
- Secrets auto-redacted in command output
- Secrets never exposed to agent context
