import crypto from 'node:crypto';

const ALGORITHM = 'aes-256-gcm';
const KEY_LENGTH = 32;
const IV_LENGTH = 16;
const SALT_LENGTH = 32;
const TAG_LENGTH = 16;
const PBKDF2_ITERATIONS = 600000;
const DIGEST = 'sha512';

export function deriveKey(passphrase, salt) {
  return crypto.pbkdf2Sync(
    Buffer.from(passphrase, 'utf-8'),
    salt,
    PBKDF2_ITERATIONS,
    KEY_LENGTH,
    DIGEST
  );
}

export function encrypt(plaintext, passphrase) {
  const salt = crypto.randomBytes(SALT_LENGTH);
  const key = deriveKey(passphrase, salt);
  const iv = crypto.randomBytes(IV_LENGTH);
  const cipher = crypto.createCipheriv(ALGORITHM, key, iv);

  const plainBuffer = Buffer.from(JSON.stringify(plaintext), 'utf-8');
  const encrypted = Buffer.concat([cipher.update(plainBuffer), cipher.final()]);
  const authTag = cipher.getAuthTag();

  return JSON.stringify({
    ciphertext: encrypted.toString('base64'),
    iv: iv.toString('base64'),
    salt: salt.toString('base64'),
    authTag: authTag.toString('base64'),
    version: 1,
  });
}

export function decrypt(encryptedStr, passphrase) {
  let parsed;
  try {
    parsed = JSON.parse(encryptedStr);
  } catch {
    throw new Error('Invalid encrypted vault format');
  }

  const { ciphertext, iv, salt, authTag } = parsed;
  if (!ciphertext || !iv || !salt || !authTag) {
    throw new Error('Missing required encryption fields');
  }

  const key = deriveKey(passphrase, Buffer.from(salt, 'base64'));
  const decipher = crypto.createDecipheriv(
    ALGORITHM,
    key,
    Buffer.from(iv, 'base64')
  );
  decipher.setAuthTag(Buffer.from(authTag, 'base64'));

  const decrypted = Buffer.concat([
    decipher.update(Buffer.from(ciphertext, 'base64')),
    decipher.final(),
  ]);

  return JSON.parse(decrypted.toString('utf-8'));
}

export function hashValue(value) {
  return crypto.createHash('sha256').update(value).digest('hex');
}
