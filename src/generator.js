import crypto from 'node:crypto';

const CHARACTER_SETS = {
  alpha: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ',
  alphanumeric: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789',
  numeric: '0123456789',
  hex: '0123456789abcdef',
  base64: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/',
  base64url: 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_',
  password: 'abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789!@#$%^&*()_+-=[]{}|;:,.<>?',
};

export function generateSecret({ length = 32, type = 'base64', charset } = {}) {
  const validLength = Math.max(1, Math.min(length, 4096));
  const chars = charset || CHARACTER_SETS[type];
  if (!chars) {
    throw new Error(`Unknown type "${type}". Valid types: ${Object.keys(CHARACTER_SETS).join(', ')}`);
  }
  const bytes = crypto.randomBytes(validLength);
  let result = '';
  for (let i = 0; i < validLength; i++) {
    result += chars[bytes[i] % chars.length];
  }
  return result;
}

export function generateUUID() {
  return crypto.randomUUID();
}

export function generateAPIKey({ prefix = 'vf', separator = '_', length = 32 } = {}) {
  const key = generateSecret({ length, type: 'base64url' });
  return prefix ? `${prefix}${separator}${key}` : key;
}
