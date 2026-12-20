import { randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import bcrypt from 'bcryptjs';

const SCRYPT_OPTIONS = { N: 32768, r: 8, p: 3, maxmem: 48 * 1024 * 1024 };
const SALT_BYTES = 16;
const HASH_BYTES = 32;
const MAX_HASH_OPERATIONS = 2;
const MAX_PENDING_OPERATIONS = 16;
let active = 0;
const waiting: (() => void)[] = [];

export class AuthenticationBusyError extends Error {}

async function bounded<T>(operation: () => Promise<T>): Promise<T> {
  if (active >= MAX_HASH_OPERATIONS) {
    if (waiting.length >= MAX_PENDING_OPERATIONS) {throw new AuthenticationBusyError('Authentication is busy');}
    await new Promise<void>((resolve) => waiting.push(resolve));
  } else {
    active++;
  }
  try {
    return await operation();
  } finally {
    const next = waiting.shift();
    if (next) {next();} else {active--;}
  }
}

function derive(password: string, salt: Buffer): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    scrypt(password, salt, HASH_BYTES, SCRYPT_OPTIONS, (error, hash) => {
      if (error) {reject(error);} else {resolve(hash);}
    });
  });
}

export function hashPassword(password: string): Promise<string> {
  return bounded(async () => {
    const salt = randomBytes(SALT_BYTES);
    const hash = await derive(password, salt);
    return `scrypt$${salt.toString('hex')}$${hash.toString('hex')}`;
  });
}

export function verifyPassword(password: string, encoded: string): Promise<boolean> {
  return bounded(async () => {
    if (encoded.startsWith('$2')) {return bcrypt.compare(password, encoded);}
    const [, saltHex, hashHex] = encoded.split('$');
    if (!encoded.startsWith('scrypt$') || !/^[a-f0-9]{32}$/.test(saltHex ?? '') || !/^[a-f0-9]{64}$/.test(hashHex ?? '')) {return false;}
    const actual = await derive(password, Buffer.from(saltHex, 'hex'));
    return timingSafeEqual(actual, Buffer.from(hashHex, 'hex'));
  });
}

export const dummyPasswordHash = `scrypt$${randomBytes(SALT_BYTES).toString('hex')}$${randomBytes(HASH_BYTES).toString('hex')}`;
