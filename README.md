# stfu 🤫

[![License](https://img.shields.io/badge/License-MIT-yellow)](https://opensource.org/licenses/MIT)

**Your secrets deserve silence.**

A Rust reimplementation of [psst](https://github.com/Michaelliv/psst) — an AI-native secrets manager where agents use secrets without seeing them.

---

## The Problem

AI agents keep seeing your secrets:

```bash
# "just read the .env"
cat .env

# "here, use this key"
sk-live-4wB7xK9mN2pL8qR3...
```

Your secrets end up:
- 📜 In the model's context window
- 📟 In your terminal history
- 📁 In that log file you forgot about
- 🎓 Training data (maybe?)

**There's a better way.**

---

## What if agents could *use* secrets without *seeing* them?

```bash
# Agent writes this:
stfu STRIPE_KEY -- curl -H "Authorization: Bearer $STRIPE_KEY" https://api.stripe.com

# What the agent sees:
# ✅ Command executed successfully

# What actually ran:
# curl -H "Authorization: Bearer sk_live_abc123..." https://api.stripe.com
```

The secret never touches the agent's context. It's injected into the subprocess environment at runtime.

**The agent orchestrates. stfu handles the secrets.**

---

## For Humans

You set up stfu once. Then your agent handles the rest.

### Installation

```bash
cargo install stfu
```

### Setup (one-time)

```bash
# Create vault (stores encryption key in your OS keychain)
stfu init

# Add your secrets
stfu set STRIPE_KEY          # Interactive prompt, value hidden
stfu set OPENAI_API_KEY
stfu set DATABASE_URL

# Verify
stfu list
```

### Managing Secrets

```bash
stfu set <NAME>               # Add/update secret (interactive)
stfu set <NAME> --stdin       # Pipe value in (for scripts)
stfu get <NAME>               # View value (debugging only)
stfu list                     # List all secret names
stfu rm <NAME>                # Delete secret

# Import/export
stfu import .env              # Import from .env file
stfu import --stdin           # Import from stdin
stfu import --from-env        # Import from environment variables
stfu export                   # Export to stdout (.env format)
stfu export --env-file .env   # Export to file
```

### Environments

Organize secrets by environment (dev/staging/prod):

```bash
stfu init --env prod          # Create vault for "prod" environment
stfu --env prod set API_KEY   # Set secret in prod
stfu --env prod list          # List secrets in prod
stfu --env prod API_KEY -- curl https://api.example.com

# List all environments
stfu list envs
```

Environments are stored in `~/.stfu/envs/<name>/vault.db`.

You can also use the `STFU_ENV` environment variable:
```bash
export STFU_ENV=prod
stfu list                     # Uses prod environment
```

### Global Flags

All commands support:
```bash
-g, --global                  # Use global vault (~/.stfu/)
--env <name>                  # Use specific environment
--tag <name>                  # Filter by tag (repeatable)
--json                        # Structured JSON output
-q, --quiet                   # Suppress output, use exit codes
```

### Local vs Global Vaults

By default, stfu creates a **local vault** in your project directory:

```bash
stfu init                     # Creates .stfu/ in current directory
stfu init --env dev           # Creates .stfu/envs/dev/ in current directory
```

For user-wide secrets, use the global vault:

```bash
stfu init --global            # Creates ~/.stfu/
stfu --global set API_KEY     # Store in global vault
stfu --global list            # List global secrets
```

### Secret Scanning

Prevent accidentally committing secrets to git:

```bash
# Scan files for leaked secrets
stfu scan                     # Scan all tracked files
stfu scan --staged            # Scan only git staged files
stfu scan --path ./src        # Scan specific directory
```

### Secret History & Rollback

Accidentally overwritten a secret? stfu keeps the last 10 versions automatically.

```bash
# View version history
stfu history API_KEY

# Restore a previous version
stfu rollback API_KEY --to 1
# ✓ Rolled back API_KEY to v1
```

### Secret Tags

Organize secrets with tags:

```bash
# Add tags when setting secrets
stfu set AWS_KEY --tag aws --tag prod
stfu set STRIPE_KEY --tag payments --tag prod

# Manage tags on existing secrets
stfu tag DB_URL prod                  # Add tag
stfu untag DB_URL dev                 # Remove tag

# List secrets filtered by tag
stfu list --tag aws                   # Only aws-tagged secrets

# Run commands with tagged secrets only
stfu --tag aws -- aws s3 ls           # Inject only aws-tagged secrets
```

---

## For Agents

**You don't read secrets. You use them.**

### The Simple Way

```bash
stfu run <command>
```

This injects **all** vault secrets into the command's environment. You never see the values.

```bash
stfu run ./deploy.sh
stfu run python my_script.py
stfu run docker-compose up
```

### Specific Secrets

```bash
stfu <SECRET_NAME> [SECRET_NAME...] -- <command>
```

```bash
# Single secret
stfu STRIPE_KEY -- curl -H "Authorization: Bearer $STRIPE_KEY" https://api.stripe.com

# Multiple secrets
stfu AWS_ACCESS_KEY_ID AWS_SECRET_ACCESS_KEY -- aws s3 ls
```

### What You Get Back

- Exit code of the command
- stdout/stderr of the command (with secrets automatically redacted)
- **Not** the secret value

Secrets are automatically replaced with `[REDACTED]` in command output. Use `--no-mask` to disable.

---

## How It Works

```
┌───────────────────────────────────────────────────────┐
│  Agent Context                                        │
│                                                       │
│  "I need to deploy the app"                           │
│  > stfu run ./deploy.sh                               │
│                                                       │
│  [Command executed, exit code 0]                      │
│                                                       │
│  (Agent never sees any secret values)                 │
└───────────────────────────────────────────────────────┘
                          │
                          ▼
┌───────────────────────────────────────────────────────┐
│  stfu                                                 │
│                                                       │
│  1. Retrieve encryption key from OS Keychain          │
│  2. Decrypt STRIPE_KEY from local vault               │
│  3. Inject into subprocess environment                │
│  4. Execute: curl ... (with $STRIPE_KEY expanded)     │
│  5. Return exit code to agent                         │
└───────────────────────────────────────────────────────┘
```

**Security model:**
- Secrets encrypted at rest (AES-256-GCM)
- Encryption key stored in OS Keychain (macOS Keychain, libsecret, Windows Credential Manager)
- Secrets automatically redacted in command output (`[REDACTED]`)
- Secrets never exposed to agent context
- Zero friction for legitimate use

---

## CI / Headless Environments

When keychain isn't available, use the `STFU_PASSWORD` environment variable:

```bash
export STFU_PASSWORD="your-master-password"
stfu STRIPE_KEY -- ./deploy.sh
```

---

## Development

```bash
# Build
cargo build

# Run locally
cargo run -- --help

# Run tests
cargo test

# Release build
cargo build --release
```

---

## License

MIT

---

<p align="center">
  <b>stfu</b> — <i>your secrets deserve silence</i>
</p>