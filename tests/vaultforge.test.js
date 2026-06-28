import { describe, it, expect, beforeEach, afterEach } from 'vitest';
import { encrypt, decrypt, deriveKey, hashValue } from '../src/encryption.js';
import { VaultManager } from '../src/vault.js';
import { generateSecret, generateAPIKey, generateUUID } from '../src/generator.js';
import { Injector } from '../src/injector.js';
import { ConfigManager } from '../src/config.js';
import { unlinkSync, existsSync, writeFileSync, mkdirSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { randomBytes } from 'node:crypto';

const TEST_PASSPHRASE = 'test-passphrase-123!@#';
let tmpDir;
let vaultPath;

function setupTempVault() {
  tmpDir = join(tmpdir(), `vaultforge-test-${randomBytes(4).toString('hex')}`);
  mkdirSync(tmpDir, { recursive: true });
  vaultPath = join(tmpDir, 'vaultforge-vault.json');
  return vaultPath;
}

function cleanupTemp() {
  try {
    if (vaultPath && existsSync(vaultPath)) unlinkSync(vaultPath);
    if (tmpDir && existsSync(tmpDir)) {
      try { unlinkSync(join(tmpDir, 'vaultforge-config.json')); } catch {}
      try { unlinkSync(join(tmpDir, 'config.json')); } catch {}
    }
  } catch {}
}

describe('Encryption Module', () => {
  it('should encrypt and decrypt roundtrip', () => {
    const data = { secrets: { key: 'value' }, version: 1 };
    const encrypted = encrypt(data, TEST_PASSPHRASE);
    expect(encrypted).toBeTruthy();
    const parsed = JSON.parse(encrypted);
    expect(parsed.ciphertext).toBeTruthy();
    expect(parsed.iv).toBeTruthy();
    expect(parsed.salt).toBeTruthy();
    expect(parsed.authTag).toBeTruthy();
    expect(parsed.version).toBe(1);

    const decrypted = decrypt(encrypted, TEST_PASSPHRASE);
    expect(decrypted).toEqual(data);
  });

  it('should fail with wrong passphrase', () => {
    const data = { secrets: { key: 'value' } };
    const encrypted = encrypt(data, TEST_PASSPHRASE);
    expect(() => decrypt(encrypted, 'wrong-passphrase')).toThrow();
  });

  it('should fail with tampered ciphertext', () => {
    const data = { secrets: { key: 'value' } };
    const encrypted = encrypt(data, TEST_PASSPHRASE);
    const parsed = JSON.parse(encrypted);
    parsed.ciphertext = 'AAAA' + parsed.ciphertext.slice(4);
    expect(() => decrypt(JSON.stringify(parsed), TEST_PASSPHRASE)).toThrow();
  });

  it('should derive consistent keys from same passphrase and salt', () => {
    const salt = Buffer.from('test-salt-12345678901234567890123456789012', 'utf-8');
    const key1 = deriveKey(TEST_PASSPHRASE, salt);
    const key2 = deriveKey(TEST_PASSPHRASE, salt);
    expect(key1).toEqual(key2);
  });

  it('should derive different keys from different salts', () => {
    const salt1 = Buffer.from('test-salt-11111111111111111111111111111111', 'utf-8');
    const salt2 = Buffer.from('test-salt-22222222222222222222222222222222', 'utf-8');
    const key1 = deriveKey(TEST_PASSPHRASE, salt1);
    const key2 = deriveKey(TEST_PASSPHRASE, salt2);
    expect(key1).not.toEqual(key2);
  });

  it('should produce consistent hashValue', () => {
    const hash1 = hashValue('my-secret-value');
    const hash2 = hashValue('my-secret-value');
    expect(hash1).toBe(hash2);
    expect(hash1.length).toBe(64);
  });

  it('should produce different hashes for different values', () => {
    const hash1 = hashValue('value1');
    const hash2 = hashValue('value2');
    expect(hash1).not.toBe(hash2);
  });
});

describe('VaultManager', () => {
  beforeEach(() => {
    setupTempVault();
  });

  afterEach(() => {
    cleanupTemp();
  });

  it('should create a new vault', () => {
    const vault = new VaultManager(vaultPath);
    vault.init(TEST_PASSPHRASE);
    expect(existsSync(vaultPath)).toBe(true);
    expect(vault.unlocked).toBe(true);
  });

  it('should unlock and lock the vault', () => {
    const vault = new VaultManager(vaultPath);
    vault.init(TEST_PASSPHRASE);
    vault.lock();
    expect(vault.unlocked).toBe(false);

    vault.unlock(TEST_PASSPHRASE);
    expect(vault.unlocked).toBe(true);
  });

  it('should add and retrieve a secret', () => {
    const vault = new VaultManager(vaultPath);
    vault.init(TEST_PASSPHRASE);
    vault.addSecret('my-api-key', 'sk-12345', { description: 'Test key' }, TEST_PASSPHRASE);

    const secret = vault.getSecret('my-api-key');
    expect(secret.name).toBe('my-api-key');
    expect(secret.value).toBe('sk-12345');
    expect(secret.metadata.description).toBe('Test key');
  });

  it('should list secrets', () => {
    const vault = new VaultManager(vaultPath);
    vault.init(TEST_PASSPHRASE);
    vault.addSecret('key1', 'val1', {}, TEST_PASSPHRASE);
    vault.addSecret('key2', 'val2', {}, TEST_PASSPHRASE);

    const list = vault.listSecrets();
    expect(list).toHaveLength(2);
    expect(list.map(s => s.name)).toContain('key1');
    expect(list.map(s => s.name)).toContain('key2');
  });

  it('should remove a secret', () => {
    const vault = new VaultManager(vaultPath);
    vault.init(TEST_PASSPHRASE);
    vault.addSecret('temp-key', 'temp-val', {}, TEST_PASSPHRASE);
    vault.removeSecret('temp-key', TEST_PASSPHRASE);

    expect(() => vault.getSecret('temp-key')).toThrow();
    expect(vault.listSecrets()).toHaveLength(0);
  });

  it('should rotate a secret and log history', () => {
    const vault = new VaultManager(vaultPath);
    vault.init(TEST_PASSPHRASE);
    vault.addSecret('rotatable', 'old-value', {}, TEST_PASSPHRASE);

    const result = vault.rotateSecret('rotatable', 'new-value', 'test-user', TEST_PASSPHRASE);
    expect(result.oldHash).toBe(hashValue('old-value'));
    expect(result.newHash).toBe(hashValue('new-value'));

    const secret = vault.getSecret('rotatable');
    expect(secret.value).toBe('new-value');
    expect(secret.rotationHistory).toHaveLength(1);
    expect(secret.rotationHistory[0].user).toBe('test-user');
  });

  it('should get audit log', () => {
    const vault = new VaultManager(vaultPath);
    vault.init(TEST_PASSPHRASE);
    vault.addSecret('secret-a', 'val-a', {}, TEST_PASSPHRASE);
    vault.addSecret('secret-b', 'val-b', {}, TEST_PASSPHRASE);
    vault.rotateSecret('secret-a', 'new-a', 'user1', TEST_PASSPHRASE);
    vault.rotateSecret('secret-b', 'new-b', 'user2', TEST_PASSPHRASE);

    const allEntries = vault.getAuditLog();
    expect(allEntries).toHaveLength(2);

    const filtered = vault.getAuditLog('secret-a');
    expect(filtered).toHaveLength(1);
    expect(filtered[0].secretName).toBe('secret-a');
  });

  it('should persist data to disk', () => {
    const vault1 = new VaultManager(vaultPath);
    vault1.init(TEST_PASSPHRASE);
    vault1.addSecret('persistent', 'disk-value', {}, TEST_PASSPHRASE);
    vault1.lock();

    const vault2 = new VaultManager(vaultPath);
    vault2.unlock(TEST_PASSPHRASE);
    const secret = vault2.getSecret('persistent');
    expect(secret.value).toBe('disk-value');
  });

  it('should throw on duplicate secret add', () => {
    const vault = new VaultManager(vaultPath);
    vault.init(TEST_PASSPHRASE);
    vault.addSecret('dup', 'val1', {}, TEST_PASSPHRASE);
    expect(() => vault.addSecret('dup', 'val2', {}, TEST_PASSPHRASE)).toThrow();
  });

  it('should throw on missing secret get', () => {
    const vault = new VaultManager(vaultPath);
    vault.init(TEST_PASSPHRASE);
    expect(() => vault.getSecret('nonexistent')).toThrow();
  });

  it('should throw on locked vault operations', () => {
    const vault = new VaultManager(vaultPath);
    vault.init(TEST_PASSPHRASE);
    vault.lock();
    expect(() => vault.listSecrets()).toThrow();
    expect(() => vault.getSecret('x')).toThrow();
  });

  it('should get all secret values', () => {
    const vault = new VaultManager(vaultPath);
    vault.init(TEST_PASSPHRASE);
    vault.addSecret('a', '1', {}, TEST_PASSPHRASE);
    vault.addSecret('b', '2', {}, TEST_PASSPHRASE);
    const all = vault.getAllSecretValues();
    expect(all).toEqual({ a: '1', b: '2' });
  });
});

describe('Secret Generator', () => {
  it('should generate a secret of specified length', () => {
    const secret = generateSecret({ length: 48, type: 'base64' });
    expect(secret.length).toBe(48);
  });

  it('should generate hex secrets', () => {
    const secret = generateSecret({ length: 16, type: 'hex' });
    expect(secret).toMatch(/^[0-9a-f]+$/);
    expect(secret.length).toBe(16);
  });

  it('should generate numeric secrets', () => {
    const secret = generateSecret({ length: 10, type: 'numeric' });
    expect(secret).toMatch(/^[0-9]+$/);
    expect(secret.length).toBe(10);
  });

  it('should generate password with special chars', () => {
    const secret = generateSecret({ length: 20, type: 'password' });
    expect(secret.length).toBe(20);
  });

  it('should generate unique values each time', () => {
    const s1 = generateSecret({ length: 32, type: 'base64' });
    const s2 = generateSecret({ length: 32, type: 'base64' });
    expect(s1).not.toBe(s2);
  });

  it('should generate API keys with prefix', () => {
    const key = generateAPIKey({ prefix: 'sk', length: 24 });
    expect(key).toMatch(/^sk_/);
    expect(key.length).toBeGreaterThan(3);
  });

  it('should generate UUIDs', () => {
    const uuid = generateUUID();
    expect(uuid).toMatch(/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/);
  });

  it('should throw on unknown type', () => {
    expect(() => generateSecret({ type: 'invalid' })).toThrow();
  });
});

describe('Injector', () => {
  let vault;
  let vaultPath;
  let injector;

  beforeEach(() => {
    vaultPath = setupTempVault();
    vault = new VaultManager(vaultPath);
    vault.init(TEST_PASSPHRASE);
    vault.addSecret('DB_PASSWORD', 'supersecret', {}, TEST_PASSPHRASE);
    vault.addSecret('API_KEY', 'ak-12345', {}, TEST_PASSPHRASE);
    injector = new Injector(vault);
  });

  afterEach(() => {
    cleanupTemp();
  });

  it('should inject into a template string', () => {
    const templatePath = join(tmpDir, 'template.txt');
    writeFileSync(templatePath, 'password = {{DB_PASSWORD}}\nkey = {{API_KEY}}', 'utf-8');
    const result = injector.injectFile(templatePath, null, { DB_PASSWORD: 'supersecret', API_KEY: 'ak-12345' });
    expect(result).toContain('password = supersecret');
    expect(result).toContain('key = ak-12345');
  });

  it('should generate env export statements', () => {
    const result = injector.generateEnvExport({ DB_PASSWORD: 'supersecret', API_KEY: 'ak-12345' });
    expect(result).toContain("export DB_PASSWORD='supersecret'");
    expect(result).toContain("export API_KEY='ak-12345'");
  });

  it('should inject docker-compose template', () => {
    const templatePath = join(tmpDir, 'docker-compose.yml');
    writeFileSync(templatePath, `version: '3'
services:
  app:
    image: myapp
    environment:
      DB_PASSWORD: {{DB_PASSWORD}}
      API_KEY: {{API_KEY}}`, 'utf-8');
    const result = injector.injectDockerCompose(templatePath, null, { DB_PASSWORD: 'supersecret', API_KEY: 'ak-12345' });
    expect(result).toContain('DB_PASSWORD: supersecret');
    expect(result).toContain('API_KEY: ak-12345');
  });

  it('should inject kubernetes template', () => {
    const templatePath = join(tmpDir, 'k8s-deployment.yaml');
    writeFileSync(templatePath, `apiVersion: v1
kind: Pod
metadata:
  name: myapp
spec:
  containers:
  - name: app
    env:
    - name: DB_PASSWORD
      value: {{DB_PASSWORD}}`, 'utf-8');
    const result = injector.injectKubernetes(templatePath, null, { DB_PASSWORD: 'supersecret' });
    expect(result).toContain('value: supersecret');
  });
});

describe('ConfigManager', () => {
  it('should have default values', () => {
    const cm = new ConfigManager();
    expect(cm.get('vaultPath')).toBe('./vaultforge-vault.json');
    expect(cm.get('aws.region')).toBe('us-east-1');
  });

  it('should set and get values', () => {
    const cm = new ConfigManager();
    cm.set('vaultPath', '/custom/path/vault.json');
    expect(cm.get('vaultPath')).toBe('/custom/path/vault.json');
  });

  it('should return all config', () => {
    const cm = new ConfigManager();
    const all = cm.getAll();
    expect(all.vaultPath).toBeTruthy();
    expect(all.aws).toBeTruthy();
  });

  it('should reset config', () => {
    const cm = new ConfigManager();
    cm.set('vaultPath', '/custom/path.json');
    cm.reset();
    expect(cm.get('vaultPath')).toBe('./vaultforge-vault.json');
  });
});
