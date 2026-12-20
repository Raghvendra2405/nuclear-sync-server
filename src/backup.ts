import 'dotenv/config';
import Database from 'better-sqlite3';
import { resolve } from 'node:path';
import { openSync, closeSync, unlinkSync } from 'node:fs';

const source = resolve(process.env.DB_PATH ?? 'users.db');
const targetArgument = process.argv[2];
if (!targetArgument) throw new Error('Usage: npm run backup -- <new-backup-file>');
const target = resolve(targetArgument);
if (source === target) throw new Error('Choose a new backup file.');
const database = new Database(source, { readonly: true, fileMustExist: true });
let created = false;
try {
  const fd = openSync(target, 'wx', 0o600);
  created = true;
  closeSync(fd);
  await database.backup(target);
  const snapshot = new Database(target, { readonly: true, fileMustExist: true });
  try {
    if (snapshot.pragma('quick_check', { simple: true }) !== 'ok') {throw new Error('Backup integrity check failed');}
  } finally { snapshot.close(); }
  console.log('SQLite backup completed.');
} catch (error) {
  if (created) unlinkSync(target);
  throw error;
} finally {
  database.close();
}
