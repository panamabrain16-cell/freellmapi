import crypto from 'crypto';

/**
 * Portable, password-protected key export files (#2431).
 *
 * The plain JSON export is readable by anyone who holds the file, and the
 * install-local ENCRYPTION_KEY that guards the database at rest is useless
 * here: it lives on the machine that wrote the file, so the encrypted export
 * is keyed to a password the user chooses. The result is a container that
 * decrypts on ANY install — exactly the portability a backup dump never had
 * (see services/backups.ts, which refuses cross-machine restores of api_keys).
 *
 * Layout: a JSON envelope, each field base64.
 *   {
 *     "format": "freellmapi-keys-enc",
 *     "version": 1,
 *     "kdf": "scrypt",
 *     "salt": "<b64>",
 *     "iv": "<b64>",
 *     "tag": "<b64>",
 *     "ciphertext": "<b64>"
 *   }
 *
 * The plaintext payload is the same export JSON the `format=json` route
 * returns — so the import side decrypts it and hands the text to the regular
 * JSON exporter-parser. No new key format is invented here; the container is
 * purely transport protection.
 */

const FORMAT = 'freellmapi-keys-enc';
const CONTAINER_VERSION = 1;

// Same KDF family the app password uses (lib/password.ts) — Node built-ins
// only, so a portable file has zero runtime dependencies on either side.
const KDF = 'scrypt';
const KDF_OPTIONS = { N: 16384, r: 8, p: 1 } as const;
const KEY_BYTES = 32;
const SALT_BYTES = 16;
const IV_BYTES = 12;
// Pin the GCM tag length, as lib/crypto.ts does for at-rest keys: without it
// Node accepts 4–16 byte tags and a forger gets a 2^32 search space.
const AUTH_TAG_BYTES = 16;
const MIN_PASSWORD_LENGTH = 4;

export interface EncryptedKeyFile {
  format: typeof FORMAT;
  version: number;
  kdf: typeof KDF;
  salt: string;
  iv: string;
  tag: string;
  ciphertext: string;
}

export class EncryptedKeyFileError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'EncryptedKeyFileError';
  }
}

/** The password was fine as input but does not open the file (bad tag). */
export class WrongKeyFilePasswordError extends EncryptedKeyFileError {
  constructor(message: string) {
    super(message);
    this.name = 'WrongKeyFilePasswordError';
  }
}

function deriveKey(password: string, salt: Buffer): Buffer {
  return crypto.scryptSync(Buffer.from(password, 'utf8'), salt, KEY_BYTES, {
    N: KDF_OPTIONS.N,
    r: KDF_OPTIONS.r,
    p: KDF_OPTIONS.p,
  });
}

const BASE64_RE = /^[A-Za-z0-9+/]+={0,2}$/;

function decodeField(name: string, value: string, exactLength?: number): Buffer {
  if (typeof value !== 'string' || !BASE64_RE.test(value) || value.length % 4 !== 0) {
    throw new EncryptedKeyFileError(`Encrypted key file is corrupt: invalid base64 in "${name}"`);
  }
  const buf = Buffer.from(value, 'base64');
  if (exactLength !== undefined && buf.length !== exactLength) {
    throw new EncryptedKeyFileError(`Encrypted key file is corrupt: "${name}" is ${buf.length} bytes, expected ${exactLength}`);
  }
  return buf;
}

/** Encrypt the plaintext export payload (already-stringified JSON) under a
 *  user-chosen password. */
export function encryptKeyFile(payloadJson: string, password: string): EncryptedKeyFile {
  if (typeof password !== 'string' || password.length < MIN_PASSWORD_LENGTH) {
    throw new EncryptedKeyFileError(`Export password must be at least ${MIN_PASSWORD_LENGTH} characters`);
  }
  const salt = crypto.randomBytes(SALT_BYTES);
  const iv = crypto.randomBytes(IV_BYTES);
  const key = deriveKey(password, salt);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv, { authTagLength: AUTH_TAG_BYTES });
  const ciphertext = Buffer.concat([cipher.update(payloadJson, 'utf8'), cipher.final()]);

  return {
    format: FORMAT,
    version: CONTAINER_VERSION,
    kdf: KDF,
    salt: salt.toString('base64'),
    iv: iv.toString('base64'),
    tag: cipher.getAuthTag().toString('base64'),
    ciphertext: ciphertext.toString('base64'),
  };
}

/** Cheap content sniff: is this text one of our containers? Valid JSON with
 *  the marker fields — true for encrypted files, false for the plain JSON
 *  export and every other import format. */
export function isEncryptedKeyFile(text: string): boolean {
  try {
    const obj: unknown = JSON.parse(text);
    if (typeof obj !== 'object' || obj === null) return false;
    const file = obj as Partial<EncryptedKeyFile>;
    return (
      file.format === FORMAT
      && file.version === CONTAINER_VERSION
      && typeof file.salt === 'string'
      && typeof file.iv === 'string'
      && typeof file.tag === 'string'
      && typeof file.ciphertext === 'string'
    );
  } catch {
    return false;
  }
}

/** Open a container with its password and return the plaintext payload JSON.
 *  Throws WrongKeyFilePasswordError for a wrong password and
 *  EncryptedKeyFileError for anything malformed. */
export function decryptKeyFile(containerText: string, password: string): string {
  let file: EncryptedKeyFile;
  try {
    const obj: unknown = JSON.parse(containerText);
    if (typeof obj !== 'object' || obj === null || (obj as EncryptedKeyFile).format !== FORMAT) {
      throw new Error('not a container');
    }
    file = obj as EncryptedKeyFile;
  } catch {
    throw new EncryptedKeyFileError('This file is not an encrypted FreeLLMAPI key export');
  }

  if (file.version !== CONTAINER_VERSION) {
    throw new EncryptedKeyFileError(`Unsupported encrypted key file version ${file.version}`);
  }
  if (typeof password !== 'string' || password.length === 0) {
    throw new WrongKeyFilePasswordError('Incorrect password for this encrypted key file');
  }

  const salt = decodeField('salt', file.salt);
  const iv = decodeField('iv', file.iv, IV_BYTES);
  const tag = decodeField('tag', file.tag, AUTH_TAG_BYTES);
  const ciphertext = decodeField('ciphertext', file.ciphertext);
  const key = deriveKey(password, salt);

  const decipher = crypto.createDecipheriv('aes-256-gcm', key, iv, { authTagLength: AUTH_TAG_BYTES });
  decipher.setAuthTag(tag);
  try {
    return Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString('utf8');
  } catch {
    // GCM authentication fails on both a wrong password and a truncated or
    // tampered payload — same observable, and telling the user which it was
    // would leak nothing useful either way.
    throw new WrongKeyFilePasswordError('Incorrect password for this encrypted key file');
  }
}
