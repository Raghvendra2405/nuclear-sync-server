import { randomBytes } from 'node:crypto';
import Database from 'better-sqlite3';

export const db = new Database(process.env.DB_PATH ?? 'users.db');
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');
db.pragma('busy_timeout = 5000');

db.exec(`
  CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    verified INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    password_changed_at INTEGER NOT NULL DEFAULT 0
  );
`);

// pending_otps used to be keyed by `email` alone, so a registration code and
// a password-reset code for the same email shared one row — whichever was
// requested more recently silently clobbered the other (e.g. a stale
// resend-otp call for a 'register' token could wipe out an in-progress
// password reset). Detect that old single-column-key schema and rebuild
// with a composite (email, purpose) key instead, so each purpose gets its
// own slot. These are 10-minute codes, so dropping any in-flight ones on
// upgrade is harmless — no reason to attempt a fiddlier in-place migration
// for data this short-lived.
const existingPendingOtpColumns = db.prepare('PRAGMA table_info(pending_otps)').all() as
  { name: string; pk: number }[];
const pendingOtpNeedsCompositeKeyMigration = existingPendingOtpColumns.length > 0 &&
  !existingPendingOtpColumns.some((c) => c.name === 'purpose' && c.pk > 0);
if (pendingOtpNeedsCompositeKeyMigration) {
  db.exec('DROP TABLE pending_otps');
}

db.exec(`
  CREATE TABLE IF NOT EXISTS pending_otps (
    email TEXT NOT NULL,
    purpose TEXT NOT NULL,
    code_hash TEXT NOT NULL,
    challenge_id TEXT,
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (email, purpose)
  );
`);
const otpColumns = db.prepare('PRAGMA table_info(pending_otps)').all() as { name: string }[];
if (!otpColumns.some((column) => column.name === 'challenge_id')) {db.exec('ALTER TABLE pending_otps ADD COLUMN challenge_id TEXT');}

// password_changed_at is embedded in every issued token (session + admin) so
// that resetting a password invalidates tokens minted before the reset, even
// ones that haven't expired yet. Backfill existing rows to created_at so
// pre-migration tokens aren't all retroactively invalidated.
const userColumns = db.prepare('PRAGMA table_info(users)').all() as { name: string }[];
if (!userColumns.some((c) => c.name === 'password_changed_at')) {
  db.exec('ALTER TABLE users ADD COLUMN password_changed_at INTEGER NOT NULL DEFAULT 0');
  db.exec('UPDATE users SET password_changed_at = created_at WHERE password_changed_at = 0');
}

db.exec(`
  CREATE INDEX IF NOT EXISTS pending_otp_expiry ON pending_otps(expires_at);
  CREATE TABLE IF NOT EXISTS sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    refresh_hash TEXT NOT NULL UNIQUE,
    previous_refresh_hash TEXT,
    rotated_at INTEGER,
    created_at INTEGER NOT NULL DEFAULT 0,
    device_label TEXT NOT NULL DEFAULT 'Mobile device',
    expires_at INTEGER NOT NULL,
    password_changed_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS sessions_user ON sessions(user_id);
  CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions(expires_at);
  CREATE TABLE IF NOT EXISTS admin_sessions (
    id TEXT PRIMARY KEY,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    expires_at INTEGER NOT NULL
  );
  CREATE INDEX IF NOT EXISTS admin_sessions_expiry ON admin_sessions(expires_at);
`);
const sessionColumns = db.prepare('PRAGMA table_info(sessions)').all() as { name: string }[];
if (!sessionColumns.some((column) => column.name === 'previous_refresh_hash')) {db.exec('ALTER TABLE sessions ADD COLUMN previous_refresh_hash TEXT');}
if (!sessionColumns.some((column) => column.name === 'rotated_at')) {db.exec('ALTER TABLE sessions ADD COLUMN rotated_at INTEGER');}
if (!sessionColumns.some((column) => column.name === 'created_at')) {
  db.exec('ALTER TABLE sessions ADD COLUMN created_at INTEGER NOT NULL DEFAULT 0');
  const legacySessionLifetime = 30 * 24 * 60 * 60_000;
  db.prepare('UPDATE sessions SET created_at = MAX(0, expires_at - ?) WHERE created_at = 0').run(legacySessionLifetime);
}
if (!sessionColumns.some((column) => column.name === 'device_label')) {db.exec("ALTER TABLE sessions ADD COLUMN device_label TEXT NOT NULL DEFAULT 'Mobile device'");}
db.exec('CREATE INDEX IF NOT EXISTS sessions_previous_hash ON sessions(previous_refresh_hash)');

export type UserRow = {
  id: string;
  username: string;
  email: string;
  password_hash: string;
  verified: number;
  created_at: number;
  password_changed_at: number;
};

const userByEmail = db.prepare('SELECT * FROM users WHERE email = ?');
const userByUsername = db.prepare('SELECT * FROM users WHERE username = ?');
const userById = db.prepare('SELECT * FROM users WHERE id = ?');
export const getUserByEmail = (email: string): UserRow | undefined =>
  userByEmail.get(email) as UserRow | undefined;

export const getUserByUsername = (username: string): UserRow | undefined =>
  userByUsername.get(username) as UserRow | undefined;

export const getUserById = (id: string): UserRow | undefined =>
  userById.get(id) as UserRow | undefined;

export function upgradePasswordHash(user: UserRow, hash: string): void {
  db.prepare('UPDATE users SET password_hash = ? WHERE id = ? AND password_hash = ? AND password_changed_at = ?')
    .run(hash, user.id, user.password_hash, user.password_changed_at);
}

export type SessionRow = { id: string; user_id: string; refresh_hash: string; previous_refresh_hash: string | null;
  rotated_at: number | null; expires_at: number; password_changed_at: number };
const sessionById = db.prepare('SELECT * FROM sessions WHERE id = ?');
const sessionByHash = db.prepare('SELECT * FROM sessions WHERE refresh_hash = ?');
const sessionByPreviousHash = db.prepare('SELECT * FROM sessions WHERE previous_refresh_hash = ?');
export const getSession = (id: string): SessionRow | undefined => sessionById.get(id) as SessionRow | undefined;
export const getSessionByHash = (hash: string): SessionRow | undefined => sessionByHash.get(hash) as SessionRow | undefined;
export const getSessionByPreviousHash = (hash: string): SessionRow | undefined => sessionByPreviousHash.get(hash) as SessionRow | undefined;
export const createSession = db.transaction((user: UserRow, hash: string, expiresAt: number, deviceLabel = 'Mobile device'): string => {
  const id = randomBytes(18).toString('base64url');
  db.prepare('DELETE FROM sessions WHERE user_id = ? AND expires_at <= ?').run(user.id, Date.now());
  db.prepare('DELETE FROM sessions WHERE id IN (SELECT id FROM sessions WHERE user_id = ? ORDER BY expires_at DESC LIMIT -1 OFFSET 19)').run(user.id);
  db.prepare('INSERT INTO sessions (id, user_id, refresh_hash, expires_at, password_changed_at, created_at, device_label) VALUES (?, ?, ?, ?, ?, ?, ?)')
    .run(id, user.id, hash, expiresAt, user.password_changed_at, Date.now(), deviceLabel);
  return id;
});
export const rotateSession = (id: string, oldHash: string, newHash: string): boolean =>
  db.prepare('UPDATE sessions SET previous_refresh_hash = refresh_hash, refresh_hash = ?, rotated_at = ? WHERE id = ? AND refresh_hash = ? AND expires_at > ?')
    .run(newHash, Date.now(), id, oldHash, Date.now()).changes === 1;
export const revokeSession = (id: string): void => { db.prepare('DELETE FROM sessions WHERE id = ?').run(id); };
export type DeviceSession = { id: string; deviceLabel: string; createdAt: number; lastActiveAt: number; expiresAt: number };
const activeDeviceSessions = db.prepare<[string, number], DeviceSession>(`SELECT id, device_label AS deviceLabel,
  created_at AS createdAt, COALESCE(rotated_at, created_at) AS lastActiveAt, expires_at AS expiresAt
  FROM sessions WHERE user_id = ? AND expires_at > ? ORDER BY lastActiveAt DESC`);
export const getDeviceSessions = (userId: string): DeviceSession[] => activeDeviceSessions.all(userId, Date.now());
export const revokeDeviceSession = (userId: string, id: string): boolean =>
  db.prepare('DELETE FROM sessions WHERE user_id = ? AND id = ?').run(userId, id).changes === 1;
export function cleanExpiredData(now = Date.now()): void {
  db.prepare('DELETE FROM pending_otps WHERE expires_at <= ?').run(now);
  db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(now);
  db.prepare('DELETE FROM admin_sessions WHERE expires_at <= ?').run(now);
}

export const insertUnverifiedUser = (
  id: string,
  username: string,
  email: string,
  passwordHash: string,
): void => {
  const now = Date.now();
  db.prepare(
    'INSERT INTO users (id, username, email, password_hash, verified, created_at, password_changed_at) VALUES (?, ?, ?, ?, 0, ?, ?)',
  ).run(id, username, email, passwordHash, now, now);
};

// Re-registering an email that signed up but never verified should replace
// the stale username/password from the first attempt — otherwise completing
// verification activates whatever credentials were submitted first, not the
// ones the user most recently chose.
export const updateUnverifiedUser = (
  email: string,
  username: string,
  passwordHash: string,
): void => {
  db.prepare(
    'UPDATE users SET username = ?, password_hash = ?, password_changed_at = ? WHERE email = ? AND verified = 0',
  ).run(username, passwordHash, Date.now(), email);
};

export const markUserVerified = (email: string): void => {
  db.prepare('UPDATE users SET verified = 1 WHERE email = ?').run(email);
};

export const updateUserPassword = (email: string, passwordHash: string): void => {
  db.transaction(() => {
    db.prepare('UPDATE users SET password_hash = ?, password_changed_at = MAX(password_changed_at + 1, ?) WHERE email = ?').run(passwordHash, Date.now(), email);
    db.prepare('DELETE FROM sessions WHERE user_id = (SELECT id FROM users WHERE email = ?)').run(email);
    db.prepare('DELETE FROM admin_sessions WHERE user_id = (SELECT id FROM users WHERE email = ?)').run(email);
  })();
};

export const deleteUser = (email: string): void => {
  db.prepare('DELETE FROM users WHERE email = ?').run(email);
};

export const setPendingOtp = (
  email: string,
  codeHash: string,
  expiresAt: number,
  purpose: string,
  challengeId: string,
): void => {
  db.prepare(
    'INSERT OR REPLACE INTO pending_otps (email, purpose, code_hash, expires_at, attempts, challenge_id) VALUES (?, ?, ?, ?, 0, ?)',
  ).run(email, purpose, codeHash, expiresAt, challengeId);
};

export const getPendingOtp = (
  email: string,
  purpose: string,
): { code_hash: string; expires_at: number; challenge_id: string | null } | undefined =>
  db.prepare('SELECT code_hash, expires_at, challenge_id FROM pending_otps WHERE email = ? AND purpose = ?').get(email, purpose) as
    | { code_hash: string; expires_at: number; challenge_id: string | null }
    | undefined;

export const clearPendingOtp = (email: string, purpose: string): void => {
  db.prepare('DELETE FROM pending_otps WHERE email = ? AND purpose = ?').run(email, purpose);
};

// Synchronous, so it can't be interleaved by another request's JS — bounds
// brute-force guessing of the 6-digit code regardless of how many requests
// race each other within the OTP's validity window.
export const incrementOtpAttempts = (email: string, purpose: string): number => {
  db.prepare('UPDATE pending_otps SET attempts = attempts + 1 WHERE email = ? AND purpose = ?').run(email, purpose);
  const row = db.prepare('SELECT attempts FROM pending_otps WHERE email = ? AND purpose = ?').get(email, purpose) as
    | { attempts: number }
    | undefined;
  return row?.attempts ?? 0;
};

// The single-use guard: deletes only if the row still matches the hash we
// just verified, and reports whether *this* call was the one that removed
// it. Two concurrent requests that both pass bcrypt.compare on the same code
// will race here, but only one can see changes > 0 — the loser must be
// rejected rather than allowed to also complete the verification/reset.
export const claimPendingOtp = (email: string, purpose: string, codeHash: string): boolean => {
  const result = db.prepare('DELETE FROM pending_otps WHERE email = ? AND purpose = ? AND code_hash = ? AND expires_at > ?')
    .run(email, purpose, codeHash, Date.now());
  return result.changes > 0;
};
