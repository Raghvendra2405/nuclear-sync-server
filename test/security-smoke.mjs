import assert from 'node:assert/strict';
import { spawn } from 'node:child_process';
import { once } from 'node:events';
import { mkdtemp, rm } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join, dirname, resolve } from 'node:path';
import { createHmac, randomBytes } from 'node:crypto';
import Database from 'better-sqlite3';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import WebSocket from 'ws';

const folder = await mkdtemp(join(tmpdir(), 'nuclear-sync-test-'));
const databasePath = join(folder, 'test.db');
const env = { ...process.env, NODE_ENV: 'test', REQUIRE_TLS: 'false', REQUIRE_SESSION_V2: 'false',
  ALLOW_LEGACY_WS_TOKEN: 'true', HOST: '127.0.0.1', PORT: '0', DB_PATH: databasePath, ADMIN_EMAILS: 'admin@example.test',
  ADMIN_REQUIRE_MFA: 'true', ADMIN_TOTP_SECRETS: '{"admin@example.test":"GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"}', OTP_VALIDATION_TOKEN_SECRET: randomBytes(32).toString('hex'),
  AUTH_TOKEN_SECRET: randomBytes(32).toString('hex') };
const sockets = new Set();
let server;
let base;

async function start() {
  server = spawn(process.execPath, ['dist/server.js'], { env, stdio: ['ignore', 'pipe', 'pipe'] });
  let output = '';
  await new Promise((resolve, reject) => {
    const timer = setTimeout(() => reject(new Error('Server startup timeout')), 10_000);
    server.stderr.on('data', (chunk) => { output += chunk; });
    server.stdout.on('data', (chunk) => {
      output += chunk;
      const match = output.match(/listening on http:\/\/127\.0\.0\.1:(\d+)/);
      if (match) {clearTimeout(timer); base = `http://127.0.0.1:${match[1]}`; resolve();}
    });
    server.once('exit', (code) => {clearTimeout(timer); reject(new Error(`Server exited ${code}: ${output}`));});
    server.once('error', (error) => {clearTimeout(timer); reject(error);});
  });
}

async function stop() {
  for (const ws of sockets) ws.terminate();
  sockets.clear();
  if (server && server.exitCode === null && server.signalCode === null) {
    const exited = once(server, 'exit');
    server.kill('SIGTERM');
    await exited;
  }
}

async function post(path, body, token) {
  return fetch(base + path, { method: 'POST', headers: { 'Content-Type': 'application/json', ...(token ? { Authorization: `Bearer ${token}` } : {}) },
    body: JSON.stringify(body), signal: AbortSignal.timeout(10_000) });
}

async function login(email, sessionVersion) {
  const response = await post('/auth/login', { email, password: 'Test-password-123', sessionVersion });
  assert.equal(response.status, 200);
  return response.json();
}

async function connect(token, protocol = 2, ticket = false) {
  const address = base.replace('http:', 'ws:') + `/?${ticket ? 'ticket' : 'token'}=${encodeURIComponent(token)}&protocol=${protocol}`;
  const socket = new WebSocket(address);
  sockets.add(socket);
  await once(socket, 'open');
  return socket;
}

function receive(socket) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => finish(reject, new Error('WebSocket message timeout')), 5000);
    const onMessage = (raw) => finish(resolve, JSON.parse(raw.toString()));
    const onClose = (code) => finish(reject, new Error(`Socket closed ${code}`));
    function finish(callback, value) {
      clearTimeout(timer);
      socket.off('message', onMessage);
      socket.off('close', onClose);
      callback(value);
    }
    socket.once('message', onMessage);
    socket.once('close', onClose);
  });
}

function send(socket, message) {socket.send(JSON.stringify(message));}

try {
  const legacyDb = new Database(databasePath);
  const legacyCreatedAt = Date.now() - 1000;
  const legacyHash = bcrypt.hashSync('Test-password-123', 10);
  legacyDb.exec(`CREATE TABLE users (id TEXT PRIMARY KEY, username TEXT NOT NULL UNIQUE, email TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL, verified INTEGER NOT NULL DEFAULT 0, created_at INTEGER NOT NULL)`);
  legacyDb.exec(`CREATE TABLE pending_otps (email TEXT PRIMARY KEY, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL)`);
  legacyDb.prepare('INSERT INTO users VALUES (?, ?, ?, ?, 1, ?)').run('test-host', 'Test Host', 'host@example.test', legacyHash, legacyCreatedAt);
  legacyDb.close();
  await start();
  const db = new Database(databasePath);
  const hash = bcrypt.hashSync('Test-password-123', 10);
  const insert = db.prepare('INSERT INTO users (id, username, email, password_hash, verified, created_at, password_changed_at) VALUES (?, ?, ?, ?, 1, ?, ?)');
  const now = Date.now();
  assert.equal(db.prepare('SELECT password_changed_at FROM users WHERE id = ?').get('test-host').password_changed_at, legacyCreatedAt);
  console.log('PASS: migration preserves existing verified accounts');
  insert.run('test-guest', 'Test Guest', 'guest@example.test', hash, now, now);
  insert.run('test-admin', 'Test Admin', 'admin@example.test', hash, now, now);
  insert.run('test-otp', 'Test OTP', 'otp@example.test', hash, now, now);
  db.prepare('UPDATE users SET verified = 0 WHERE id = ?').run('test-otp');
  const salt = randomBytes(16).toString('hex');
  const codeHash = `otp$${salt}$${createHmac('sha256', env.OTP_VALIDATION_TOKEN_SECRET).update(`${salt}:123456`).digest('hex')}`;
  db.prepare('INSERT INTO pending_otps(email,purpose,code_hash,challenge_id,expires_at) VALUES (?, ?, ?, ?, ?)').run('otp@example.test', 'register', codeHash, 'current-challenge', now + 60_000);
  const otp = (challenge) => jwt.sign({ email: 'otp@example.test', purpose: 'register', challenge }, env.OTP_VALIDATION_TOKEN_SECRET, { expiresIn: '1m' });
  assert.equal((await post('/auth/verify-otp', { otpToken: otp('old-challenge'), code: '123456' })).status, 400);
  assert.equal((await post('/auth/verify-otp', { otpToken: otp('current-challenge'), code: '123456' })).status, 200);
  assert.equal((await post('/auth/verify-otp', { otpToken: otp('current-challenge'), code: '123456' })).status, 400);
  console.log('PASS: OTP request binding and single-use verified signup');

  const beforeReset = await login('otp@example.test', 2);
  db.prepare('INSERT INTO pending_otps(email,purpose,code_hash,challenge_id,expires_at) VALUES (?, ?, ?, ?, ?)')
    .run('otp@example.test', 'reset', codeHash, 'reset-challenge', now + 60_000);
  const resetToken = jwt.sign({ email: 'otp@example.test', purpose: 'reset', challenge: 'reset-challenge' }, env.OTP_VALIDATION_TOKEN_SECRET, { expiresIn: '1m' });
  const reset = await post('/auth/reset-password', { otpToken: resetToken, code: '123456', newPassword: 'Replacement-password-123', sessionVersion: 2 });
  assert.equal(reset.status, 200);
  assert.equal((await fetch(base + '/auth/me', { headers: { Authorization: `Bearer ${beforeReset.token}` } })).status, 401);
  assert.equal((await post('/auth/reset-password', { otpToken: resetToken, code: '123456', newPassword: 'Another-password-123' })).status, 400);
  console.log('PASS: password-reset transaction invalidates previous sessions');

  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)));
  const digest = createHmac('sha1', '12345678901234567890').update(counter).digest();
  const code = String((digest.readUInt32BE(digest[digest.length - 1] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0');
  assert.equal((await post('/analytics/login', { email: 'admin@example.test', password: 'Test-password-123' })).status, 401);
  const admin = await post('/analytics/login', { email: 'admin@example.test', password: 'Test-password-123', code });
  assert.equal(admin.status, 204);
  const cookie = admin.headers.get('set-cookie').split(';')[0];
  assert.equal((await post('/analytics/login', { email: 'admin@example.test', password: 'Test-password-123', code })).status, 401);
  assert.equal((await fetch(base + '/analytics/dashboard', { headers: { Cookie: cookie } })).status, 200);
  assert.equal((await fetch(base + '/analytics/logout', { method: 'POST', headers: { Cookie: cookie } })).status, 204);
  assert.equal((await fetch(base + '/analytics/dashboard', { headers: { Cookie: cookie } })).status, 401);
  console.log('PASS: admin MFA, replay protection and cookie revocation');

  const host = await login('host@example.test', 2);
  assert.ok(host.refreshToken);
  assert.equal(host.expiresIn, 900);
  assert.match(db.prepare('SELECT password_hash FROM users WHERE id = ?').get('test-host').password_hash, /^scrypt\$/);
  db.close();
  const guest = await login('guest@example.test');
  assert.equal(guest.refreshToken, undefined);
  const otherDevice = await login('host@example.test', 2);
  const guestDevice = await login('guest@example.test', 2);
  const devicesResponse = await fetch(base + '/auth/sessions', { headers: { Authorization: `Bearer ${host.token}` } });
  assert.equal(devicesResponse.status, 200);
  const devices = (await devicesResponse.json()).sessions;
  assert.equal(devices.length, 2);
  assert.equal(devices.filter((device) => device.current).length, 1);
  const otherId = devices.find((device) => !device.current).id;
  assert.equal((await post(`/auth/sessions/${otherId}/revoke`, {}, guestDevice.token)).status, 404);
  const remoteSocket = await connect(otherDevice.token);
  const remoteClosed = once(remoteSocket, 'close');
  assert.equal((await post(`/auth/sessions/${otherId}/revoke`, {}, host.token)).status, 204);
  assert.equal((await remoteClosed)[0], 4001);
  assert.equal((await fetch(base + '/auth/me', { headers: { Authorization: `Bearer ${otherDevice.token}` } })).status, 401);
  console.log('PASS: device session listing, ownership checks and remote sign-out');
  const refreshedResponse = await post('/auth/refresh', { refreshToken: host.refreshToken });
  assert.equal(refreshedResponse.status, 200);
  const refreshed = await refreshedResponse.json();
  assert.notEqual(refreshed.refreshToken, host.refreshToken);
  const retry = await (await post('/auth/refresh', { refreshToken: host.refreshToken })).json();
  assert.equal(retry.refreshToken, refreshed.refreshToken);
  console.log('PASS: password migration, legacy login, rotating and retryable refresh tokens');

  const ticketResponse = await post('/auth/socket-ticket', {}, refreshed.token);
  assert.equal(ticketResponse.status, 200);
  const { ticket } = await ticketResponse.json();
  const first = await connect(ticket, 2, true);
  await assert.rejects(connect(ticket, 2, true));
  const second = await connect(guest.token, 1);
  let message = receive(first);
  send(first, { type: 'create-room' });
  const room = (await message).room;
  assert.equal(room.members.length, 1);
  message = receive(first);
  const joined = receive(second);
  send(second, { type: 'join-room', code: room.code });
  assert.equal((await message).room.members.length, 2);
  assert.equal((await joined).room.members.length, 2);

  const track = { id: 'youtube:abcdefghijk', title: 'Test', artist: 'Test Artist', durationMs: 120_000, artwork: 'file:///private' };
  message = receive(first);
  const legacy = receive(second);
  send(first, { type: 'add-to-queue', track });
  const delta = await message;
  assert.equal(delta.type, 'room-update');
  assert.equal(delta.update.queueChange.type, 'add');
  assert.equal(delta.update.queueChange.item.track.artwork, undefined);
  assert.equal((await legacy).room.queue.length, 1);
  message = receive(first);
  send(first, { type: 'sync-room' });
  assert.equal((await message).room.queue.length, 1);
  console.log('PASS: one-use socket ticket, legacy client interoperability, revision updates and snapshot recovery');

  for (let index = 0; index < 25; index++) {
    message = receive(first);
    const nextLegacy = receive(second);
    send(first, { type: 'add-to-queue', track: { ...track, id: `test:${index}`, artwork: undefined } });
    assert.equal((await message).type, 'room-update');
    await nextLegacy;
  }
  const samples = [];
  let deltaBytes = 0;
  let snapshotBytes = 0;
  for (let index = 0; index < 20; index++) {
    message = receive(first);
    const nextLegacy = receive(second);
    const started = performance.now();
    send(first, { type: 'seek', positionMs: index * 1000 });
    deltaBytes = Buffer.byteLength(JSON.stringify(await message));
    samples.push(performance.now() - started);
    snapshotBytes = Buffer.byteLength(JSON.stringify(await nextLegacy));
  }
  samples.sort((first, second) => first - second);
  assert.ok(deltaBytes < snapshotBytes / 2);
  console.log(`MEASURE: 26-track room playback update ${deltaBytes} bytes vs ${snapshotBytes} bytes; loopback p95 ${samples[18].toFixed(2)} ms`);

  for (let attempt = 0; attempt < 4; attempt++) {
    const result = await post('/auth/register', { email: 'host@example.test', username: 'Test Host', password: 'Test-password-123' });
    assert.equal(result.status, attempt < 3 ? 409 : 429);
  }
  const oversized = await post('/auth/login', { email: 'x'.repeat(70_000), password: 'test' });
  assert.equal(oversized.status, 413);
  const oversizedSocket = await connect(guest.token, 1);
  const closed = once(oversizedSocket, 'close');
  oversizedSocket.send('x'.repeat(20_000));
  assert.equal((await closed)[0], 1009);
  console.log('PASS: registration rate limit and HTTP/WebSocket payload limits');

  await new Promise((resolve) => setTimeout(resolve, 1200));
  await stop();
  await start();
  const resumed = await connect(refreshed.token);
  message = receive(resumed);
  send(resumed, { type: 'join-room', code: room.code });
  const restored = await message;
  assert.equal(restored.room.queue.length, 26);
  assert.equal(restored.isHost, true);
  const revoked = once(resumed, 'close');
  assert.equal((await post('/auth/logout', { refreshToken: refreshed.refreshToken }, refreshed.token)).status, 204);
  assert.equal((await revoked)[0], 4001);
  const me = await fetch(base + '/auth/me', { headers: { Authorization: `Bearer ${refreshed.token}` } });
  assert.equal(me.status, 401);
  console.log('PASS: room restart recovery, logout revocation, rejected revoked access token');

  const backupPath = join(folder, 'backup.db');
  const backup = spawn(process.execPath, ['dist/backup.js', backupPath], { env, stdio: 'ignore' });
  const [backupExit] = await once(backup, 'exit');
  assert.equal(backupExit, 0);
  const snapshot = new Database(backupPath, { readonly: true });
  assert.equal(snapshot.pragma('quick_check', { simple: true }), 'ok');
  assert.equal(snapshot.prepare('SELECT COUNT(*) AS count FROM users').get().count, 4);
  snapshot.close();
  console.log('PASS: online SQLite backup and independent restore verification');

  await stop();
  env.REQUIRE_TLS = 'true';
  env.REQUIRE_SESSION_V2 = 'true';
  env.ALLOW_LEGACY_WS_TOKEN = 'false';
  await start();
  assert.equal((await fetch(base + '/health')).status, 200);
  assert.equal((await post('/auth/login', { email: 'guest@example.test', password: 'Test-password-123' })).status, 403);
  const secureLogin = await fetch(base + '/auth/login', { method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Forwarded-Proto': 'https' },
    body: JSON.stringify({ email: 'guest@example.test', password: 'Test-password-123', sessionVersion: 2 }) });
  assert.equal(secureLogin.status, 200);
  const secureSession = await secureLogin.json();
  const secureTicketResponse = await fetch(base + '/auth/socket-ticket', { method: 'POST',
    headers: { Authorization: `Bearer ${secureSession.token}`, 'X-Forwarded-Proto': 'https' } });
  assert.equal(secureTicketResponse.status, 200);
  const secureTicket = await secureTicketResponse.json();
  await assert.rejects(once(new WebSocket(base.replace('http:', 'ws:') + `/?token=${secureSession.token}`, {
    headers: { 'X-Forwarded-Proto': 'https' },
  }), 'open'));
  const secureSocket = new WebSocket(base.replace('http:', 'ws:') + `/?ticket=${secureTicket.ticket}&protocol=2`, {
    headers: { 'X-Forwarded-Proto': 'https' },
  });
  sockets.add(secureSocket);
  await once(secureSocket, 'open');
  console.log('PASS: HTTPS enforcement and secure-migration WebSocket configuration');
} finally {
  await stop();
  assert.equal(dirname(resolve(folder)), resolve(tmpdir()));
  await rm(folder, { recursive: true, force: true });
}
