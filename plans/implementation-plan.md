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
- [ ] Initialize Cargo project with dependencies
- [ ] Create module structure

### Phase 2: Core Vault
- [ ] `vault/crypto.rs` — AES-256-GCM encrypt/decrypt, keyToBuffer
- [ ] `vault/database.rs` — SQLite open, schema init, migrations
- [ ] `vault/keychain.rs` — OS keychain store/get/check, generateKey
- [ ] `vault/mod.rs` — Vault struct with all methods (set, get, list, tags, history, rollback, etc.)

### Phase 3: Utilities
- [ ] `utils/exit_codes.rs` — Exit code constants
- [ ] `utils/output.rs` — OutputOptions struct, colored helpers
- [ ] `utils/input.rs` — readSecretValue, readStdin

### Phase 4: Commands
- [ ] `commands/common.rs` — get_unlocked_vault helper
- [ ] `commands/init.rs` — Create vault
- [ ] `commands/set.rs` — Set secret
- [ ] `commands/get.rs` — Get secret value
- [ ] `commands/list.rs` — List secrets
- [ ] `commands/rm.rs` — Remove secret
- [ ] `commands/import.rs` — Import from .env/stdin/env vars
- [ ] `commands/export.rs` — Export to stdout/.env file
- [ ] `commands/exec.rs` — Run command with specific secrets + env var expansion + output masking
- [ ] `commands/run.rs` — Run command with all secrets
- [ ] `commands/scan.rs` — Scan files for leaked secrets
- [ ] `commands/history.rs` — Show version history
- [ ] `commands/rollback.rs` — Restore to version N
- [ ] `commands/tag.rs` — Add/remove tags
- [ ] `commands/list_envs.rs` — List environments

### Phase 5: CLI Entry Point
- [ ] `main.rs` — Arg parsing, global flags, command dispatch (matching psst's exact CLI)
- [ ] `lib.rs` — Public SDK API

### Phase 6: Tests
- [ ] Vault crypto tests (encrypt/decrypt round-trip, key derivation)
- [ ] Vault integration tests (set/get/list/rm/tags/history/rollback)
- [ ] Import/export tests (parse .env, escaping)
- [ ] Exec tests (env var expansion, output masking)
- [ ] CLI integration tests

### Phase 7: Documentation
- [ ] README.md with usage matching psst
- [ ] .gitignore for Rust

## Security Model (matching psst)
- AES-256-GCM encryption at rest
- Encryption key in OS keychain (macOS Keychain, Linux libsecret, Windows Credential Manager)
- STFU_PASSWORD env var fallback for CI/headless
- Secrets auto-redacted in command output
- Secrets never exposed to agent context
