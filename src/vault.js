import { readFileSync, writeFileSync, existsSync, mkdirSync } from 'node:fs';
import { join, dirname } from 'node:path';
import { encrypt, decrypt, hashValue } from './encryption.js';

export class VaultManager {
  constructor(vaultPath) {
    this.vaultPath = vaultPath;
    this._data = null;
    this._unlocked = false;
  }

  get unlocked() {
    return this._unlocked;
  }

  init(passphrase) {
    const data = {
      version: 1,
      createdAt: new Date().toISOString(),
      updatedAt: new Date().toISOString(),
      secrets: {},
    };
    const dir = dirname(this.vaultPath);
    if (!existsSync(dir)) {
      mkdirSync(dir, { recursive: true });
    }
    const encrypted = encrypt(data, passphrase);
    writeFileSync(this.vaultPath, encrypted, 'utf-8');
    this._data = data;
    this._unlocked = true;
  }

  unlock(passphrase) {
    if (!existsSync(this.vaultPath)) {
      throw new Error(`Vault not found at ${this.vaultPath}. Run 'vaultforge init' first.`);
    }
    const content = readFileSync(this.vaultPath, 'utf-8');
    this._data = decrypt(content, passphrase);
    this._unlocked = true;
  }

  lock() {
    this._data = null;
    this._unlocked = false;
  }

  _ensureUnlocked() {
    if (!this._unlocked || !this._data) {
      throw new Error('Vault is locked. Run vaultforge open first.');
    }
  }

  _save(passphrase) {
    this._data.updatedAt = new Date().toISOString();
    const encrypted = encrypt(this._data, passphrase);
    writeFileSync(this.vaultPath, encrypted, 'utf-8');
  }

  addSecret(name, value, metadata = {}, passphrase) {
    this._ensureUnlocked();
    if (this._data.secrets[name]) {
      throw new Error(`Secret "${name}" already exists. Use rotate to change it.`);
    }
    this._data.secrets[name] = {
      value,
      metadata: {
        description: metadata.description || '',
        createdAt: new Date().toISOString(),
        lastRotatedAt: null,
        rotationPolicy: metadata.rotationPolicy || null,
        ...metadata,
      },
      rotationHistory: [],
    };
    this._save(passphrase);
  }

  getSecret(name) {
    this._ensureUnlocked();
    const secret = this._data.secrets[name];
    if (!secret) {
      throw new Error(`Secret "${name}" not found.`);
    }
    return { name, ...secret };
  }

  listSecrets() {
    this._ensureUnlocked();
    return Object.entries(this._data.secrets).map(([name, data]) => ({
      name,
      description: data.metadata.description || '',
      createdAt: data.metadata.createdAt,
      lastRotatedAt: data.metadata.lastRotatedAt,
      rotationPolicy: data.metadata.rotationPolicy,
    }));
  }

  removeSecret(name, passphrase) {
    this._ensureUnlocked();
    if (!this._data.secrets[name]) {
      throw new Error(`Secret "${name}" not found.`);
    }
    delete this._data.secrets[name];
    this._save(passphrase);
  }

  rotateSecret(name, newValue, user, passphrase) {
    this._ensureUnlocked();
    const secret = this._data.secrets[name];
    if (!secret) {
      throw new Error(`Secret "${name}" not found.`);
    }
    const oldHash = hashValue(secret.value);
    const newHash = hashValue(newValue);
    secret.rotationHistory.push({
      timestamp: new Date().toISOString(),
      oldHash,
      newHash,
      user: user || 'unknown',
    });
    secret.value = newValue;
    secret.metadata.lastRotatedAt = new Date().toISOString();
    this._save(passphrase);
    return { oldHash, newHash };
  }

  getAuditLog(name) {
    this._ensureUnlocked();
    if (name) {
      const secret = this._data.secrets[name];
      if (!secret) {
        throw new Error(`Secret "${name}" not found.`);
      }
      return secret.rotationHistory.map(entry => ({ ...entry, secretName: name }));
    }
    const entries = [];
    for (const [secretName, secret] of Object.entries(this._data.secrets)) {
      for (const entry of secret.rotationHistory) {
        entries.push({ ...entry, secretName });
      }
    }
    entries.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
    return entries;
  }

  getAllSecretValues() {
    this._ensureUnlocked();
    const result = {};
    for (const [name, secret] of Object.entries(this._data.secrets)) {
      result[name] = secret.value;
    }
    return result;
  }
}
