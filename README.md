# VaultForge

Modern CLI for creating, encrypting, and rotating secrets locally in a lightweight encrypted vault.

## Features

- **Local Encrypted Vault** - AES-256-GCM encrypted JSON file with PBKDF2 key derivation
- **Secret Generation** - Cryptographically secure random strings, passwords, API keys, hex, base64
- **Secret Rotation** - Rotate secrets with full audit history (old hash, new hash, user, timestamp)
- **Cloud Sync** - Push/pull secrets to AWS Secrets Manager, GCP Secret Manager, HashiCorp Vault
- **Template Injection** - Inject secrets into Docker Compose, Kubernetes manifests, env files
- **Environment Export** - Generate `export` statements for shell sourcing
- **Scheduled Rotation** - Background daemon with cron-based rotation
- **Audit Log** - Full rotation history with filtering by secret name
- **Config Management** - Persistent configuration for cloud providers and templates

## Installation

```bash
npm install -g vaultforge
```

Or run directly:

```bash
npx vaultforge
```

## Quick Start

```bash
# Create a new vault
vaultforge init

# Unlock the vault
vaultforge open

# Add a secret
vaultforge add DB_PASSWORD

# Generate and add a secret
vaultforge add API_KEY --generate --length 48

# List secrets
vaultforge list

# Get a secret value
vaultforge get DB_PASSWORD

# Rotate a secret
vaultforge rotate API_KEY --user alice

# View audit log
vaultforge audit

# Lock the vault
vaultforge close
```

## Commands

| Command | Description |
|---------|-------------|
| `init` | Create a new encrypted vault |
| `open` | Unlock the vault for subsequent commands |
| `close` | Lock the vault and clear decrypted data |
| `add <name>` | Add a new secret (prompts for value or use `--generate`) |
| `get <name>` | Print a secret value to stdout |
| `list` | List all secret names and metadata |
| `remove <name>` | Delete a secret |
| `rotate <name>` | Generate new value, log old/new hash |
| `generate` | Generate a random secret (with `--add <name>` to also store) |
| `sync <direction>` | Push/pull secrets to/from cloud provider |
| `inject <template>` | Replace `{{placeholder}}` in files with decrypted secrets |
| `env` | Output `export` statements for sourcing |
| `audit [name]` | Show rotation history |
| `schedule` | Start a daemon that rotates secrets on a cron schedule |
| `config` | View or set configuration |

## Cloud Sync

```bash
# Push all secrets to AWS
vaultforge sync push --provider aws

# Pull a specific secret from GCP
vaultforge sync pull --provider gcp --name DB_PASSWORD --project-id my-project

# Push to HashiCorp Vault
vaultforge sync push --provider vault --vault-addr http://vault:8200 --vault-token hvs.xxx
```

## Template Injection

```bash
# Inject into docker-compose.yml
vaultforge inject docker-compose.yml -o docker-compose.prod.yml

# Inject into Kubernetes manifest
vaultforge inject k8s-deployment.yaml -f k8s -o deployment-injected.yaml

# Generate .env file
vaultforge inject .env.example -f env -o .env
```

Templates use Handlebars syntax: `{{SECRET_NAME}}`

## Environment Export

```bash
eval $(vaultforge env)
# or with specific secrets
eval $(vaultforge env --secrets DB_PASSWORD,API_KEY)
```

## Scheduled Rotation

```bash
# Interactive mode
vaultforge schedule

# One-shot with options
vaultforge schedule --cron "0 0 * * 0" --name API_KEY --length 64 --type base64
```

## Configuration

```bash
# View all config
vaultforge config

# Set default cloud provider
vaultforge config --set defaultCloudProvider aws

# Set AWS region
vaultforge config --set aws.region us-west-2

# Reset config
vaultforge config --reset
```

## Programmatic API

```javascript
import { VaultManager, generateSecret } from 'vaultforge';

const vault = new VaultManager('./vaultforge-vault.json');
vault.unlock('your-passphrase');

const secret = vault.getSecret('DB_PASSWORD');
console.log(secret.value);

vault.rotateSecret('API_KEY', generateSecret({ length: 48 }), 'ci-bot', 'your-passphrase');
vault.lock();
```

## Security

- Secrets are encrypted at rest using **AES-256-GCM** (authenticated encryption)
- Key derivation uses **PBKDF2** with 600,000 iterations and SHA-512
- Each encryption uses a unique random salt and IV
- Decrypted data is held only in memory and cleared on `close`
- Rotation history stores only hashes, never plaintext values
- No secrets are written to disk in plaintext unless explicitly forced

## License

MIT
