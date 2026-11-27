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
    created_at INTEGER NOT NULL
  );
  CREATE TABLE IF NOT EXISTS pending_otps (
    email TEXT PRIMARY KEY,
    code_hash TEXT NOT NULL,
    expires_at INTEGER NOT NULL
  );
`);

export type UserRow = {
  id: string;
  username: string;
  email: string;
  password_hash: string;
  verified: number;
  created_at: number;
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
  db.prepare(
    'INSERT INTO users (id, username, email, password_hash, verified, created_at) VALUES (?, ?, ?, ?, 0, ?)',
  ).run(id, username, email, passwordHash, Date.now());
};

export const markUserVerified = (email: string): void => {
  db.prepare('UPDATE users SET verified = 1 WHERE email = ?').run(email);
};

export const deleteUser = (email: string): void => {
  db.prepare('DELETE FROM users WHERE email = ?').run(email);
};

export const setPendingOtp = (email: string, codeHash: string, expiresAt: number): void => {
  db.prepare(
    'INSERT OR REPLACE INTO pending_otps (email, code_hash, expires_at) VALUES (?, ?, ?)',
  ).run(email, codeHash, expiresAt);
};

export const getPendingOtp = (
  email: string,
): { code_hash: string; expires_at: number } | undefined =>
  db.prepare('SELECT code_hash, expires_at FROM pending_otps WHERE email = ?').get(email) as
    | { code_hash: string; expires_at: number }
    | undefined;

export const clearPendingOtp = (email: string): void => {
  db.prepare('DELETE FROM pending_otps WHERE email = ?').run(email);
};
