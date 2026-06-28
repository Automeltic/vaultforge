#!/usr/bin/env node
import { Command } from 'commander';
import inquirer from 'inquirer';
import chalk from 'chalk';
import { readFileSync, existsSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { VaultManager } from '../src/vault.js';
import { generateSecret, generateAPIKey, generateUUID } from '../src/generator.js';
import { CloudIntegrator } from '../src/cloud/integrator.js';
import { Injector } from '../src/injector.js';
import { Scheduler } from '../src/scheduler.js';
import { ConfigManager } from '../src/config.js';

const __dirname = dirname(fileURLToPath(import.meta.url));
const pkg = JSON.parse(readFileSync(join(__dirname, '..', 'package.json'), 'utf-8'));

const program = new Command();
const config = new ConfigManager();

function getVaultPath() {
  return config.get('vaultPath') || './vaultforge-vault.json';
}

function getVault() {
  return new VaultManager(getVaultPath());
}

function requireUnlocked(vault) {
  if (!vault.unlocked) {
    console.error(chalk.red('Vault is locked. Run "vaultforge open" first.'));
    process.exit(1);
  }
}

program
  .name('vaultforge')
  .description('Modern CLI for creating, encrypting, and rotating secrets')
  .version(pkg.version);

program
  .command('init')
  .description('Create a new encrypted vault')
  .action(async () => {
    try {
      const { passphrase, confirm } = await inquirer.prompt([
        { type: 'password', name: 'passphrase', message: 'Enter vault passphrase:', mask: '*' },
        { type: 'password', name: 'confirm', message: 'Confirm passphrase:', mask: '*' },
      ]);
      if (passphrase !== confirm) {
        console.error(chalk.red('Passphrases do not match.'));
        process.exit(1);
      }
      const vault = getVault();
      vault.init(passphrase);
      console.log(chalk.green('Vault created successfully at', getVaultPath()));
    } catch (err) {
      console.error(chalk.red('Error:', err.message));
      process.exit(1);
    }
  });

program
  .command('open')
  .description('Unlock the vault for subsequent commands')
  .action(async () => {
    try {
      const { passphrase } = await inquirer.prompt([
        { type: 'password', name: 'passphrase', message: 'Enter vault passphrase:', mask: '*' },
      ]);
      const vault = getVault();
      vault.unlock(passphrase);
      console.log(chalk.green('Vault unlocked.'));
    } catch (err) {
      console.error(chalk.red('Error:', err.message));
      process.exit(1);
    }
  });

program
  .command('close')
  .description('Lock the vault and clear decrypted data from memory')
  .action(() => {
    const vault = getVault();
    vault.lock();
    console.log(chalk.green('Vault locked.'));
  });

program
  .command('add')
  .description('Add a new secret to the vault')
  .argument('<name>', 'Secret name')
  .option('-g, --generate', 'Generate a random value')
  .option('-l, --length <length>', 'Length of generated secret', parseInt)
  .option('-t, --type <type>', 'Type of generated secret (base64, hex, password, etc.)')
  .option('-d, --description <description>', 'Description of the secret')
  .action(async (name, options) => {
    try {
      const vault = getVault();
      const { passphrase } = await inquirer.prompt([
        { type: 'password', name: 'passphrase', message: 'Enter vault passphrase:', mask: '*' },
      ]);
      vault.unlock(passphrase);

      let value;
      if (options.generate) {
        value = generateSecret({ length: options.length || 32, type: options.type || 'base64' });
        console.log(chalk.cyan('Generated value:', value));
      } else {
        const answer = await inquirer.prompt([
          { type: 'password', name: 'value', message: `Enter value for "${name}":`, mask: '*' },
        ]);
        value = answer.value;
      }

      vault.addSecret(name, value, { description: options.description || '' }, passphrase);
      console.log(chalk.green(`Secret "${name}" added.`));
      vault.lock();
    } catch (err) {
      console.error(chalk.red('Error:', err.message));
      process.exit(1);
    }
  });

program
  .command('get')
  .description('Print a secret value to stdout')
  .argument('<name>', 'Secret name')
  .action(async (name) => {
    try {
      const vault = getVault();
      const { passphrase } = await inquirer.prompt([
        { type: 'password', name: 'passphrase', message: 'Enter vault passphrase:', mask: '*' },
      ]);
      vault.unlock(passphrase);
      const secret = vault.getSecret(name);
      console.log(secret.value);
      vault.lock();
    } catch (err) {
      console.error(chalk.red('Error:', err.message));
      process.exit(1);
    }
  });

program
  .command('list')
  .description('List all secret names and metadata')
  .action(async () => {
    try {
      const vault = getVault();
      const { passphrase } = await inquirer.prompt([
        { type: 'password', name: 'passphrase', message: 'Enter vault passphrase:', mask: '*' },
      ]);
      vault.unlock(passphrase);
      const secrets = vault.listSecrets();
      if (secrets.length === 0) {
        console.log(chalk.yellow('No secrets in vault.'));
      } else {
        for (const s of secrets) {
          console.log(`${chalk.cyan(s.name)}${s.description ? ' - ' + s.description : ''}`);
          console.log(`  Created: ${s.createdAt}${s.lastRotatedAt ? ' | Last rotated: ' + s.lastRotatedAt : ''}`);
        }
      }
      vault.lock();
    } catch (err) {
      console.error(chalk.red('Error:', err.message));
      process.exit(1);
    }
  });

program
  .command('remove')
  .description('Delete a secret from the vault')
  .argument('<name>', 'Secret name')
  .action(async (name) => {
    try {
      const vault = getVault();
      const { passphrase } = await inquirer.prompt([
        { type: 'password', name: 'passphrase', message: 'Enter vault passphrase:', mask: '*' },
      ]);
      vault.unlock(passphrase);
      vault.removeSecret(name, passphrase);
      console.log(chalk.green(`Secret "${name}" removed.`));
      vault.lock();
    } catch (err) {
      console.error(chalk.red('Error:', err.message));
      process.exit(1);
    }
  });

program
  .command('rotate')
  .description('Generate a new value for a secret and log the rotation')
  .argument('<name>', 'Secret name')
  .option('-l, --length <length>', 'Length of generated secret', parseInt)
  .option('-t, --type <type>', 'Type of generated secret')
  .option('-u, --user <user>', 'User performing the rotation')
  .action(async (name, options) => {
    try {
      const vault = getVault();
      const { passphrase } = await inquirer.prompt([
        { type: 'password', name: 'passphrase', message: 'Enter vault passphrase:', mask: '*' },
      ]);
      vault.unlock(passphrase);
      const newValue = generateSecret({ length: options.length || 32, type: options.type || 'base64' });
      const user = options.user || process.env.USER || 'unknown';
      const { oldHash, newHash } = vault.rotateSecret(name, newValue, user, passphrase);
      console.log(chalk.green(`Secret "${name}" rotated.`));
      console.log(chalk.cyan('Old hash:'), oldHash);
      console.log(chalk.cyan('New hash:'), newHash);
      vault.lock();
    } catch (err) {
      console.error(chalk.red('Error:', err.message));
      process.exit(1);
    }
  });

program
  .command('generate')
  .description('Generate a random secret (optionally add to vault)')
  .option('-l, --length <length>', 'Length of generated secret', parseInt)
  .option('-t, --type <type>', 'Type (base64, hex, password, alphanumeric, numeric, alpha)')
  .option('--api-key', 'Generate an API key')
  .option('--uuid', 'Generate a UUID')
  .option('--add <name>', 'Also add to vault with this name')
  .action(async (options) => {
    try {
      let value;
      if (options.apiKey) {
        value = generateAPIKey({ length: options.length || 32 });
      } else if (options.uuid) {
        value = generateUUID();
      } else {
        value = generateSecret({ length: options.length || 32, type: options.type || 'base64' });
      }
      console.log(value);

      if (options.add) {
        const vault = getVault();
        const { passphrase } = await inquirer.prompt([
          { type: 'password', name: 'passphrase', message: 'Enter vault passphrase:', mask: '*' },
        ]);
        vault.unlock(passphrase);
        vault.addSecret(options.add, value, {}, passphrase);
        console.log(chalk.green(`Secret "${options.add}" added to vault.`));
        vault.lock();
      }
    } catch (err) {
      console.error(chalk.red('Error:', err.message));
      process.exit(1);
    }
  });

program
  .command('sync')
  .description('Sync secrets with a cloud provider')
  .argument('<direction>', 'push or pull')
  .option('-p, --provider <provider>', 'Cloud provider (aws, gcp, vault)')
  .option('-n, --name <name>', 'Secret name (sync all if omitted)')
  .option('-r, --region <region>', 'AWS region')
  .option('--project-id <projectId>', 'GCP project ID')
  .option('--vault-addr <address>', 'HashiCorp Vault address')
  .option('--vault-token <token>', 'HashiCorp Vault token')
  .action(async (direction, options) => {
    try {
      const provider = options.provider || config.get('defaultCloudProvider');
      if (!provider) {
        console.error(chalk.red('No provider specified. Use --provider or set defaultCloudProvider in config.'));
        process.exit(1);
      }

      const providerConfig = {
        region: options.region || config.get('aws.region'),
        projectId: options.projectId || config.get('gcp.projectId'),
        address: options.vaultAddr || config.get('vault.address'),
        token: options.vaultToken || config.get('vault.token'),
        mountPath: config.get('vault.mountPath'),
      };

      const vault = getVault();
      const { passphrase } = await inquirer.prompt([
        { type: 'password', name: 'passphrase', message: 'Enter vault passphrase:', mask: '*' },
      ]);
      vault.unlock(passphrase);

      const integrator = new CloudIntegrator(provider, providerConfig);

      if (direction === 'push') {
        if (options.name) {
          const secret = vault.getSecret(options.name);
          await integrator.push(options.name, secret.value);
          console.log(chalk.green(`Pushed "${options.name}" to ${provider}.`));
        } else {
          const secrets = vault.listSecrets();
          for (const s of secrets) {
            const secret = vault.getSecret(s.name);
            await integrator.push(s.name, secret.value);
            console.log(chalk.green(`Pushed "${s.name}" to ${provider}.`));
          }
        }
      } else if (direction === 'pull') {
        if (options.name) {
          const value = await integrator.pull(options.name);
          try {
            vault.addSecret(options.name, value, {}, passphrase);
          } catch {
            vault.rotateSecret(options.name, value, 'cloud-sync', passphrase);
          }
          console.log(chalk.green(`Pulled "${options.name}" from ${provider}.`));
        } else {
          const names = await integrator.list();
          for (const name of names) {
            const value = await integrator.pull(name);
            try {
              vault.addSecret(name, value, {}, passphrase);
            } catch {
              vault.rotateSecret(name, value, 'cloud-sync', passphrase);
            }
            console.log(chalk.green(`Pulled "${name}" from ${provider}.`));
          }
        }
      } else {
        console.error(chalk.red('Direction must be "push" or "pull".'));
        process.exit(1);
      }
      vault.lock();
    } catch (err) {
      console.error(chalk.red('Error:', err.message));
      process.exit(1);
    }
  });

program
  .command('inject')
  .description('Replace placeholders in a file with decrypted secrets')
  .argument('<template>', 'Template file path')
  .option('-o, --output <output>', 'Output file path (default: stdout)')
  .option('-f, --format <format>', 'Template format (docker, k8s, env, file)')
  .option('-s, --secrets <secrets>', 'Comma-separated list of secret names to inject')
  .action(async (template, options) => {
    try {
      const vault = getVault();
      const { passphrase } = await inquirer.prompt([
        { type: 'password', name: 'passphrase', message: 'Enter vault passphrase:', mask: '*' },
      ]);
      vault.unlock(passphrase);

      let secretNames;
      if (options.secrets) {
        secretNames = options.secrets.split(',').map(s => s.trim());
      } else {
        secretNames = vault.listSecrets().map(s => s.name);
      }

      const secrets = {};
      for (const name of secretNames) {
        const s = vault.getSecret(name);
        secrets[name] = s.value;
      }

      const injector = new Injector(vault);
      let result;
      const format = options.format || 'file';

      switch (format) {
        case 'docker':
        case 'docker-compose':
          result = injector.injectDockerCompose(template, options.output, secrets);
          break;
        case 'k8s':
        case 'kubernetes':
          result = injector.injectKubernetes(template, options.output, secrets);
          break;
        case 'env':
          result = injector.injectEnv(template, options.output, secrets);
          break;
        default:
          result = injector.injectFile(template, options.output, secrets);
      }

      if (!options.output) {
        console.log(result);
      } else {
        console.log(chalk.green(`Injected secrets into ${options.output}`));
      }
      vault.lock();
    } catch (err) {
      console.error(chalk.red('Error:', err.message));
      process.exit(1);
    }
  });

program
  .command('env')
  .description('Output export statements for sourcing')
  .option('-s, --secrets <secrets>', 'Comma-separated list of secret names')
  .action(async (options) => {
    try {
      const vault = getVault();
      const { passphrase } = await inquirer.prompt([
        { type: 'password', name: 'passphrase', message: 'Enter vault passphrase:', mask: '*' },
      ]);
      vault.unlock(passphrase);

      let secretNames;
      if (options.secrets) {
        secretNames = options.secrets.split(',').map(s => s.trim());
      } else {
        secretNames = vault.listSecrets().map(s => s.name);
      }

      const secrets = {};
      for (const name of secretNames) {
        const s = vault.getSecret(name);
        secrets[name] = s.value;
      }

      const injector = new Injector(vault);
      console.log(injector.generateEnvExport(secrets));
      vault.lock();
    } catch (err) {
      console.error(chalk.red('Error:', err.message));
      process.exit(1);
    }
  });

program
  .command('audit')
  .description('Show rotation history')
  .argument('[name]', 'Filter by secret name')
  .action(async (name) => {
    try {
      const vault = getVault();
      const { passphrase } = await inquirer.prompt([
        { type: 'password', name: 'passphrase', message: 'Enter vault passphrase:', mask: '*' },
      ]);
      vault.unlock(passphrase);
      const entries = vault.getAuditLog(name);
      if (entries.length === 0) {
        console.log(chalk.yellow('No audit entries found.'));
      } else {
        for (const entry of entries) {
          console.log(`${chalk.cyan(entry.timestamp)} | ${chalk.green(entry.secretName)} | user: ${entry.user}`);
          console.log(`  old: ${entry.oldHash.substring(0, 12)}... new: ${entry.newHash.substring(0, 12)}...`);
        }
      }
      vault.lock();
    } catch (err) {
      console.error(chalk.red('Error:', err.message));
      process.exit(1);
    }
  });

program
  .command('schedule')
  .description('Start a daemon that rotates secrets on a schedule')
  .option('-c, --cron <expression>', 'Cron expression (e.g. "0 0 * * 0" for weekly)')
  .option('-n, --name <name>', 'Secret name to rotate')
  .option('-l, --length <length>', 'Length of generated secret', parseInt)
  .option('-t, --type <type>', 'Type of generated secret')
  .action(async (options) => {
    try {
      if (!options.cron || !options.name) {
        const answers = await inquirer.prompt([
          { type: 'input', name: 'cron', message: 'Cron expression (e.g. "0 0 * * 0"):', default: '0 0 * * 0' },
          { type: 'input', name: 'name', message: 'Secret name to rotate:' },
        ]);
        options.cron = options.cron || answers.cron;
        options.name = options.name || answers.name;
      }

      const { passphrase } = await inquirer.prompt([
        { type: 'password', name: 'passphrase', message: 'Enter vault passphrase:', mask: '*' },
      ]);

      const scheduler = new Scheduler(getVaultPath());
      scheduler.start(passphrase, options.cron, options.name, {
        length: options.length || 32,
        type: options.type || 'base64',
      });
      console.log(chalk.green(`Scheduled rotation for "${options.name}" with cron "${options.cron}". Press Ctrl+C to stop.`));

      process.on('SIGINT', () => {
        console.log(chalk.yellow('\nStopping scheduler...'));
        scheduler.stopAll();
        process.exit(0);
      });

      process.on('SIGTERM', () => {
        scheduler.stopAll();
        process.exit(0);
      });
    } catch (err) {
      console.error(chalk.red('Error:', err.message));
      process.exit(1);
    }
  });

program
  .command('config')
  .description('View or set configuration')
  .option('-g, --get <key>', 'Get a config value')
  .option('-s, --set <key>', 'Set a config value')
  .option('-v, --value <value>', 'Value to set')
  .option('--reset', 'Reset all configuration')
  .action((options) => {
    if (options.reset) {
      config.reset();
      console.log(chalk.green('Configuration reset.'));
    } else if (options.get) {
      const val = config.get(options.get);
      console.log(val !== undefined ? val : chalk.yellow('Not set'));
    } else if (options.set && options.value !== undefined) {
      config.set(options.set, options.value);
      console.log(chalk.green(`Set ${options.set} = ${options.value}`));
    } else {
      console.log(JSON.stringify(config.getAll(), null, 2));
    }
  });

program.parse(process.argv);

if (!process.argv.slice(2).length) {
  program.outputHelp();
}
