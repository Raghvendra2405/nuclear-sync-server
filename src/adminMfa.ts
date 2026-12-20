import { createHmac, timingSafeEqual } from 'node:crypto';
import { db, type UserRow } from './db.js';

const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
const stepMs = 30_000;
const configured: unknown = JSON.parse(process.env.ADMIN_TOTP_SECRETS ?? '{}');
if (!configured || typeof configured !== 'object' || Array.isArray(configured)) {throw new Error('ADMIN_TOTP_SECRETS must be a JSON object');}

function decodeSecret(secret: unknown): Buffer {
  if (typeof secret !== 'string') {throw new Error('Invalid admin authenticator secret');}
  const input = secret.toUpperCase().replace(/\s|=+$/g, '');
  if (!/^[A-Z2-7]{32,128}$/.test(input)) {throw new Error('Admin authenticator secrets must contain 32–128 Base32 characters');}
  const bytes: number[] = [];
  let bits = 0;
  let value = 0;
  for (const character of input) {
    value = (value << 5) | alphabet.indexOf(character);
    bits += 5;
    if (bits >= 8) {
      bits -= 8;
      bytes.push((value >>> bits) & 255);
      value &= (1 << bits) - 1;
    }
  }
  return Buffer.from(bytes);
}

const secrets = new Map(Object.entries(configured).map(([email, secret]) => [email.trim().toLowerCase(), decodeSecret(secret)]));
const requireMfa = process.env.ADMIN_REQUIRE_MFA === 'true' || process.env.NODE_ENV === 'production';
db.exec(`CREATE TABLE IF NOT EXISTS admin_mfa_steps (
  user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  time_step INTEGER NOT NULL
)`);
const claimStep = db.prepare(`INSERT INTO admin_mfa_steps(user_id, time_step) VALUES (?, ?)
  ON CONFLICT(user_id) DO UPDATE SET time_step = excluded.time_step WHERE time_step < excluded.time_step`);

export function adminRequiresMfa(user: UserRow): boolean {return requireMfa || secrets.has(user.email.toLowerCase());}

function generateCode(secret: Buffer, step: number): Buffer {
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(step));
  const digest = createHmac('sha1', secret).update(counter).digest();
  const offset = digest[digest.length - 1] & 15;
  const value = (digest.readUInt32BE(offset) & 0x7fffffff) % 1_000_000;
  return Buffer.from(String(value).padStart(6, '0'));
}

export function verifyAdminMfa(user: UserRow, code: unknown, now = Date.now()): boolean {
  if (!adminRequiresMfa(user)) {return true;}
  const secret = secrets.get(user.email.toLowerCase());
  if (!secret || typeof code !== 'string' || !/^\d{6}$/.test(code)) {return false;}
  const step = Math.floor(now / stepMs);
  const candidate = Buffer.from(code);
  for (const time of [step, step - 1, step + 1]) {
    if (timingSafeEqual(candidate, generateCode(secret, time))) {return claimStep.run(user.id, time).changes === 1;}
  }
  return false;
}
