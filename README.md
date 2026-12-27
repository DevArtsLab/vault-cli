# Vault — Secure Secrets Runner & Encryption CLI

The lab's unified Python client for secrets management, environment resolution, git-crypt key lifecycle, and file encryption.

Part of the DevArts Lab `vault` architecture. Integrates with macOS Keychain (`<org>-<scope>` and `<org>-git-crypt` services) and SQLite audit tracking.

## Features

- 🔐 **File Encryption**: Fernet (AES-128-CBC) with PBKDF2-SHA256 key derivation (480,000 iterations).
- 🚀 **Environment Runner (`envrun`)**: Resolves `keychain://<service>/<account>` and `op://` references, then executes target commands.
- 🔑 **Git-Crypt Keychain Sync (`gitcrypt`)**: Stores and loads `.git-crypt.key` files directly to/from macOS Keychain and unlocks repositories.
- 📊 **Audit & Sync (`track`)**: Audits secret resolution history and tracks keyed HMAC-SHA256 value digests in `<store>/vault.db`.

## Installation

```bash
cd <workspace>/vault-cli   # sibling of the repos it serves
make install               # uv tool install --reinstall . -> vault on PATH
```

## Workspace Configuration

`vault-cli` resolves the workspace through the nearest `.workspace.json` and requires `<store>/vault.conf`.
The config must define `VAULT_ORG`; missing or malformed config fails closed instead of falling back to another org namespace.
Tracking digests use a random HMAC key stored in macOS Keychain at `<org>-tracking/value-hmac-key`.

## Usage

### 1. File Encryption & Decryption

Encrypt and decrypt arbitrary files using password-derived keys:

```bash
# Encrypt file
vault encrypt path/to/file.txt --password "my-secure-password"

# Decrypt file
vault decrypt path/to/file.txt.encrypted --password "my-secure-password" -o restored.txt
```

### 2. Environment Runner (`vault envrun`)

Resolves `keychain://` and `op://` references in template files (`.env.tpl`, `.env.local`) and runs a process:

```bash
vault envrun path/to/secrets.env.tpl -- npm run dev
vault envrun path/to/.env.local -- python app.py
```

### 3. Git-Crypt Key Management (`vault gitcrypt`)

Store symmetric keys into macOS Keychain and unlock repositories without manually passing files around:

```bash
# Store an existing key into Keychain (<org>-git-crypt service)
vault gitcrypt store <repo-slug> --key-file path/to/<repo>.git-crypt.key

# Unlock a repository using its stored Keychain key
vault gitcrypt unlock <repo-slug> --repo-dir path/to/repo

# Load key back to disk
vault gitcrypt load <repo-slug> --out-file path/to/output.key

# List stored git-crypt keys
vault gitcrypt list
```

### 4. Secret Tracking & Audit (`vault track`)

Inspect and maintain the `<store>/vault.db` SQLite registry:

```bash
# Initialize database tables
vault track init

# Sync secret references from workspace config/
vault track sync

# View recent secret resolution audit log
vault track audit --limit 20
```

## Verification

```bash
make install
make check
make test
```
