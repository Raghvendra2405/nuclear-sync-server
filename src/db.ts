import Database from 'better-sqlite3';

export const db = new Database('users.db');
db.pragma('journal_mode = WAL');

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
    expires_at INTEGER NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (email, purpose)
  );
`);

// password_changed_at is embedded in every issued token (session + admin) so
// that resetting a password invalidates tokens minted before the reset, even
// ones that haven't expired yet. Backfill existing rows to created_at so
// pre-migration tokens aren't all retroactively invalidated.
const userColumns = db.prepare('PRAGMA table_info(users)').all() as { name: string }[];
if (!userColumns.some((c) => c.name === 'password_changed_at')) {
  db.exec('ALTER TABLE users ADD COLUMN password_changed_at INTEGER NOT NULL DEFAULT 0');
  db.exec('UPDATE users SET password_changed_at = created_at WHERE password_changed_at = 0');
}

export type UserRow = {
  id: string;
  username: string;
  email: string;
  password_hash: string;
  verified: number;
  created_at: number;
  password_changed_at: number;
};

export const getUserByEmail = (email: string): UserRow | undefined =>
  db.prepare('SELECT * FROM users WHERE email = ?').get(email) as UserRow | undefined;

export const getUserByUsername = (username: string): UserRow | undefined =>
  db.prepare('SELECT * FROM users WHERE username = ?').get(username) as UserRow | undefined;

export const getUserById = (id: string): UserRow | undefined =>
  db.prepare('SELECT * FROM users WHERE id = ?').get(id) as UserRow | undefined;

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
  db.prepare('UPDATE users SET password_hash = ?, password_changed_at = ? WHERE email = ?').run(passwordHash, Date.now(), email);
};

export const deleteUser = (email: string): void => {
  db.prepare('DELETE FROM users WHERE email = ?').run(email);
};

export const setPendingOtp = (
  email: string,
  codeHash: string,
  expiresAt: number,
  purpose: string,
): void => {
  db.prepare(
    'INSERT OR REPLACE INTO pending_otps (email, purpose, code_hash, expires_at, attempts) VALUES (?, ?, ?, ?, 0)',
  ).run(email, purpose, codeHash, expiresAt);
};

export const getPendingOtp = (
  email: string,
  purpose: string,
): { code_hash: string; expires_at: number } | undefined =>
  db.prepare('SELECT code_hash, expires_at FROM pending_otps WHERE email = ? AND purpose = ?').get(email, purpose) as
    | { code_hash: string; expires_at: number }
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
  const result = db.prepare('DELETE FROM pending_otps WHERE email = ? AND purpose = ? AND code_hash = ?')
    .run(email, purpose, codeHash);
  return result.changes > 0;
};
