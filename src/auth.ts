import { createHash, createHmac, randomBytes, randomInt, timingSafeEqual } from 'node:crypto';
import type { NextFunction, Request, Response } from 'express';
import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { nanoid } from 'nanoid';

import {
  claimPendingOtp,
  clearPendingOtp,
  createSession,
  db,
  getSession,
  getSessionByHash,
  getSessionByPreviousHash,
  getDeviceSessions,
  getPendingOtp,
  getUserByEmail,
  getUserById,
  getUserByUsername,
  incrementOtpAttempts,
  insertUnverifiedUser,
  markUserVerified,
  revokeSession,
  revokeDeviceSession,
  rotateSession,
  setPendingOtp,
  updateUnverifiedUser,
  updateUserPassword,
  upgradePasswordHash,
  type UserRow,
} from './db.js';
import { sendOtpEmail, sendPasswordResetEmail } from './mailer.js';
import { createRateLimiter, enforceLimit, requestIp } from './rateLimit.js';
import { dummyPasswordHash, hashPassword, verifyPassword } from './passwords.js';
import { adminRequiresMfa } from './adminMfa.js';

const MAX_OTP_ATTEMPTS = 5;

// Keep expired and missing-code checks on the same keyed-hash path.
const DUMMY_OTP_HASH = `otp$${randomBytes(16).toString('hex')}$${randomBytes(32).toString('hex')}`;

const AUTH_LOGIN_WINDOW_MS = 10 * 60 * 1000;
// /auth/login and /analytics/login check the same password hash
// (authenticateUser), so a limiter on only one of them is trivially
// bypassed by brute-forcing through the other door instead.
const authLoginLimiter = createRateLimiter(AUTH_LOGIN_WINDOW_MS, 40);
const accountLoginLimiter = createRateLimiter(AUTH_LOGIN_WINDOW_MS, 12, 10_000);
const publicAuthLimiter = createRateLimiter(60_000, 35, 10_000);
const socketTicketLimiter = createRateLimiter(60_000, 30, 10_000);

// Caps how often a code can be (re)requested for a given email. Without
// this, the per-code attempt limit above is trivially bypassed: request a
// fresh code (setPendingOtp resets attempts to 0) as many times as needed
// for more guesses.
const OTP_REQUEST_WINDOW_MS = 10 * 60 * 1000;
const MAX_OTP_REQUESTS_PER_WINDOW = 3;
const otpRequestLimiter = createRateLimiter(OTP_REQUEST_WINDOW_MS, MAX_OTP_REQUESTS_PER_WINDOW, 10_000);
const otpIpLimiter = createRateLimiter(OTP_REQUEST_WINDOW_MS, 12, 10_000);

function otpRequestAllowed(email: string): boolean {
  return otpRequestLimiter.check(email.trim().toLowerCase()).allowed;
}

// bcrypt only hashes the first 72 bytes of its input and silently ignores
// the rest — for multibyte characters that's fewer than 72 *characters*.
// Without this check, two different passwords sharing the same 72-byte
// prefix hash identically, which is a silent, surprising loss of the
// uniqueness a password is supposed to guarantee.
const MAX_PASSWORD_BYTES = 72;
const passwordTooLong = (password: string): boolean => Buffer.byteLength(password, 'utf8') > MAX_PASSWORD_BYTES;

const OTP_SECRET = process.env.OTP_VALIDATION_TOKEN_SECRET!;
const OTP_EXPIRES_IN = process.env.OTP_VALIDATION_TOKEN_EXPIRE_IN ?? '10m';
const AUTH_SECRET = process.env.AUTH_TOKEN_SECRET!;
const AUTH_EXPIRES_IN = process.env.AUTH_TOKEN_EXPIRE_IN ?? '30d';
const OTP_TTL_MS = 10 * 60 * 1000;
const SESSION_TTL_MS = 30 * 24 * 60 * 60_000;
const ACCESS_TOKEN_SECONDS = 15 * 60;
const REFRESH_RETRY_GRACE_MS = 30_000;
const REQUIRE_SESSION_V2 = process.env.NODE_ENV === 'production'
  ? process.env.REQUIRE_SESSION_V2 !== 'false'
  : process.env.REQUIRE_SESSION_V2 === 'true';
const SOCKET_TICKET_TTL = 30_000;
const socketTickets = new Map<string, { token: string; expiresAt: number }>();
const adminEmails = new Set(
  (process.env.ADMIN_EMAILS ?? '').split(',').map((email) => email.trim().toLowerCase()).filter(Boolean),
);

if (!OTP_SECRET || !AUTH_SECRET) {
  throw new Error('OTP_VALIDATION_TOKEN_SECRET and AUTH_TOKEN_SECRET must be set (see .env)');
}
if (process.env.NODE_ENV === 'production' && (OTP_SECRET === AUTH_SECRET || OTP_SECRET.length < 32 || AUTH_SECRET.length < 32)) {
  throw new Error('Production token secrets must be distinct and at least 32 characters long.');
}

function otpHash(code: string, salt = randomBytes(16).toString('hex')): string {
  const digest = createHmac('sha256', OTP_SECRET).update(`${salt}:${code}`).digest('hex');
  return `otp$${salt}$${digest}`;
}

async function verifyOtpHash(code: string, stored: string): Promise<boolean> {
  if (!stored.startsWith('otp$')) {return verifyPassword(code, stored);}
  const [, salt, digest] = stored.split('$');
  if (!salt || !digest || !/^[a-f0-9]{64}$/.test(digest)) {return false;}
  return timingSafeEqual(Buffer.from(otpHash(code, salt).split('$')[2], 'hex'), Buffer.from(digest, 'hex'));
}

export function checkLoginLimit(req: Request, res: Response, email: string): boolean {
  return enforceLimit(res, authLoginLimiter.check(requestIp(req))) &&
    enforceLimit(res, accountLoginLimiter.check(email.trim().toLowerCase()));
}
export function resetLoginLimit(email: string): void {
  accountLoginLimiter.reset(email.trim().toLowerCase());
}

export function isAdminUser(user: UserRow): boolean {
  return user.verified === 1 && adminEmails.has(user.email.toLowerCase());
}

const adminSecret = createHmac('sha256', AUTH_SECRET).update('nuclear-analytics-v1').digest();
export const ADMIN_SESSION_SECONDS = 2 * 60 * 60;
const insertAdminSession = db.prepare('INSERT INTO admin_sessions(id, user_id, expires_at) VALUES (?, ?, ?)');
const findAdminSession = db.prepare<[string], { user_id: string; expires_at: number }>('SELECT user_id, expires_at FROM admin_sessions WHERE id = ?');
const removeAdminSession = db.prepare('DELETE FROM admin_sessions WHERE id = ?');

// Embedding password_changed_at in the token (and rejecting any token whose
// value doesn't match the user's current one) means a password reset
// invalidates every token issued before it, not just ones that have
// literally expired — otherwise a stolen/old admin or session token keeps
// working for its full lifetime regardless of password changes.
export function issueAdminToken(user: UserRow): string {
  const id = randomBytes(18).toString('base64url');
  insertAdminSession.run(id, user.id, Date.now() + ADMIN_SESSION_SECONDS * 1000);
  return jwt.sign({ sub: user.id, pwdAt: user.password_changed_at, mfa: adminRequiresMfa(user) }, adminSecret, {
    algorithm: 'HS256',
    jwtid: id,
    expiresIn: ADMIN_SESSION_SECONDS,
  });
}

// A token signed before the pwdAt claim existed has no pwdAt in its payload
// at all — it can never be given one after the fact. Unconditionally
// skipping the check for those tokens (as a first attempt at this did) does
// stop them from being mass-invalidated the moment this code deploys, but
// it also means they stay valid against *any later* reset too, for their
// whole original lifetime — a reset should kill every outstanding session,
// pre-upgrade ones included.
//
// The migration backfills password_changed_at to created_at for existing
// users (see db.ts), so "no reset has happened since the upgrade" is
// exactly the condition password_changed_at === created_at. A pre-upgrade
// token is valid only while that holds; the moment a real reset runs,
// password_changed_at moves away from created_at and every pwdAt-less
// token for that user is correctly rejected — while accounts that haven't
// reset since the upgrade aren't logged out just for deploying it. Tokens
// issued by the current code always carry a real pwdAt and get the plain
// strict check.
function tokenMatchesCurrentPassword(user: UserRow, pwdAt: number | undefined): boolean {
  if (pwdAt === undefined) {return user.password_changed_at === user.created_at;}
  return user.password_changed_at === pwdAt;
}

export function verifyAdminToken(token: string): string | null {
  try {
    const payload = jwt.verify(token, adminSecret, { algorithms: ['HS256'] });
    if (typeof payload !== 'object' || typeof payload.sub !== 'string' || typeof payload.jti !== 'string') {return null;}
    const session = findAdminSession.get(payload.jti);
    if (!session || session.user_id !== payload.sub || session.expires_at <= Date.now()) {return null;}
    const user = getUserById(payload.sub);
    if (!user || !tokenMatchesCurrentPassword(user, payload.pwdAt) || (adminRequiresMfa(user) && payload.mfa !== true)) {return null;}
    return payload.sub;
  } catch {
    return null;
  }
}

export function revokeAdminToken(token: string): void {
  try {
    const payload = jwt.verify(token, adminSecret, { algorithms: ['HS256'] });
    if (typeof payload === 'object' && typeof payload.jti === 'string') {removeAdminSession.run(payload.jti);}
  } catch { /* An invalid or expired cookie has no active session. */ }
}

export async function authenticateUser(email: string, password: string): Promise<UserRow | undefined> {
  if (passwordTooLong(password)) {return undefined;}
  const user = getUserByEmail(email.trim().toLowerCase());
  const matches = await verifyPassword(password, user?.password_hash ?? dummyPasswordHash);
  if (!user || !matches) {return undefined;}
  if (user.password_hash.startsWith('$2')) {
    upgradePasswordHash(user, await hashPassword(password));
  }
  const current = getUserById(user.id);
  return current?.password_changed_at === user.password_changed_at ? current : undefined;
}

// crypto.randomInt is a CSPRNG; Math.random() is not and its output can be
// predicted/biased, which matters for a value whose only job is to resist
// guessing.
const randomOtp = (): string => String(randomInt(100000, 1000000));

function issueSessionToken(user: UserRow): string {
  return jwt.sign(
    { sub: user.id, pwdAt: user.password_changed_at },
    AUTH_SECRET,
    { expiresIn: AUTH_EXPIRES_IN } as jwt.SignOptions,
  );
}

function refreshHash(token: string): string { return createHash('sha256').update(token).digest('hex'); }

function issueAccessToken(user: UserRow, sessionId: string): string {
  return jwt.sign({ sub: user.id, pwdAt: user.password_changed_at, sid: sessionId }, AUTH_SECRET,
    { algorithm: 'HS256', expiresIn: ACCESS_TOKEN_SECONDS });
}

function sessionResponse(user: UserRow, sessionVersion: unknown, device: unknown) {
  const profile = { id: user.id, username: user.username, email: user.email };
  if (sessionVersion !== 2 && !REQUIRE_SESSION_V2) {return { token: issueSessionToken(user), user: profile };}
  const refreshToken = randomBytes(32).toString('base64url');
  const deviceLabel = typeof device === 'string' && ['Android', 'iOS', 'Web'].includes(device) ? device : 'Mobile device';
  const sessionId = createSession(user, refreshHash(refreshToken), Date.now() + SESSION_TTL_MS, deviceLabel);
  return { token: issueAccessToken(user, sessionId), refreshToken, expiresIn: ACCESS_TOKEN_SECONDS, user: profile };
}

// Lets server.ts close any already-open WebSocket for a user as soon as
// their password changes — the auth check on those sockets only ran once at
// connect time, so without this they'd stay authenticated under the old
// password until the client happens to reconnect.
type SessionRevokedListener = (userId: string, sessionId?: string) => void;
const sessionRevokedListeners: SessionRevokedListener[] = [];
export function onSessionRevoked(listener: SessionRevokedListener): void {
  sessionRevokedListeners.push(listener);
}
function notifySessionRevoked(userId: string, sessionId?: string): void {
  for (const listener of sessionRevokedListeners) {listener(userId, sessionId);}
}

// onBeforeCommit (if given) runs synchronously, immediately before
// setPendingOtp, with no `await` between them — the register handler uses
// this to write a signup retry's new username/password hash in that same
// turn. Without that, the credentials write (sync) and the new code's
// setPendingOtp (which only happens after awaiting bcrypt.hash below) were
// two separate turns with a gap between them; a verification request
// landing in that gap could match the *old* pending code against the
// *already-updated* (new attempt's) credentials — i.e. verifying with one
// signup attempt's code could activate a different attempt's credentials.
async function sendRegistrationOtp(email: string, onBeforeCommit?: () => void): Promise<string> {
  const code = randomOtp();
  const codeHash = otpHash(code);
  const challenge = randomBytes(18).toString('base64url');
  db.transaction(() => {
    onBeforeCommit?.();
    setPendingOtp(email, codeHash, Date.now() + OTP_TTL_MS, 'register', challenge);
  })();
  await sendOtpEmail(email, code);
  return jwt.sign({ email, purpose: 'register', challenge }, OTP_SECRET, {
    expiresIn: OTP_EXPIRES_IN,
  } as jwt.SignOptions);
}

// Always returns a token shaped the same way, whether or not the account
// exists or is verified — only a real, verified account actually gets a
// pending OTP + email, so this (and /forgot-password, which calls it)
// can't be used to enumerate which emails have accounts.
//
// Two things used to leak account existence through side channels even
// though the response body didn't: (1) the non-existent-account path
// returned immediately while the existing-account path awaited an SMTP
// round trip, so response timing alone revealed which emails have
// accounts; (2) an SMTP failure on the existing-account path propagated out
// to the caller's try/catch and produced a different HTTP status. Hashing a
// code unconditionally keeps the two paths' costs similar, and the actual
// send is fire-and-forget (failures are logged, never surfaced to the
// caller) so neither timing nor delivery failures distinguish the branches.
async function sendPasswordResetOtp(email: string): Promise<string> {
  const user = getUserByEmail(email);
  const code = randomOtp();
  const codeHash = otpHash(code);
  const challenge = randomBytes(18).toString('base64url');
  if (user?.verified) {
    setPendingOtp(email, codeHash, Date.now() + OTP_TTL_MS, 'reset', challenge);
    sendPasswordResetEmail(email, code).catch((err) => {
      console.error('Failed to send password reset email', err);
    });
  }
  return jwt.sign({ email, purpose: 'reset', challenge }, OTP_SECRET, {
    expiresIn: OTP_EXPIRES_IN,
  } as jwt.SignOptions);
}

export const authRouter = Router();
authRouter.use((req, res, next) => {
  res.set('Cache-Control', 'no-store');
  if (enforceLimit(res, publicAuthLimiter.check(requestIp(req)))) {next();}
});

authRouter.post('/register', async (req: Request, res: Response) => {
  const { username, email, password } = req.body ?? {};
  if (
    typeof username !== 'string' || username.trim().length < 3 || username.length > 64 || /[\x00-\x1f\x7f]/.test(username) ||
    typeof email !== 'string' || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    typeof password !== 'string' || password.length < 8 || passwordTooLong(password)
  ) {
    res.status(400).json({ error: `Enter a username (3+ chars), a valid email, and a password between 8 and ${MAX_PASSWORD_BYTES} bytes.` });
    return;
  }

  if (!enforceLimit(res, otpIpLimiter.check(requestIp(req))) || !enforceLimit(res, otpRequestLimiter.check(email.toLowerCase()))) {return;}

  const existingByEmail = getUserByEmail(email.toLowerCase());
  if (existingByEmail?.verified) {
    res.status(409).json({ error: 'An account with this email already exists.' });
    return;
  }
  const existingByUsername = getUserByUsername(username);
  if (existingByUsername && existingByUsername.email !== email.toLowerCase()) {
    res.status(409).json({ error: 'That username is taken.' });
    return;
  }

  try {
    const passwordHash = await hashPassword(password);
    const otpToken = await sendRegistrationOtp(email.toLowerCase(), () => {
      const current = getUserByEmail(email.toLowerCase());
      if (current?.verified) {throw new Error('Account already exists');}
      if (!current) {
        insertUnverifiedUser(nanoid(), username, email.toLowerCase(), passwordHash);
      } else {
        // Retrying a never-verified signup: replace the first attempt's
        // username/password with this one, so completing verification
        // activates the credentials the user most recently submitted instead
        // of silently reviving the original (possibly forgotten) password.
        updateUnverifiedUser(email.toLowerCase(), username, passwordHash);
      }
    });
    res.json({ otpToken });
  } catch (err) {
    res.status(502).json({ error: 'Could not send the verification email. Try again shortly.' });
  }
});

authRouter.post('/resend-otp', async (req: Request, res: Response) => {
  const { otpToken } = req.body ?? {};
  if (!enforceLimit(res, otpIpLimiter.check(requestIp(req)))) {return;}
  try {
    const payload = jwt.verify(otpToken, OTP_SECRET, { algorithms: ['HS256'] }) as { email: string; purpose?: string };
    if (typeof payload.email !== 'string' || (payload.purpose !== 'reset' && payload.purpose !== 'register')) {throw new Error('Invalid OTP token');}
    if (!otpRequestAllowed(payload.email)) {
      res.status(429).json({ error: 'Too many requests — try again later.' });
      return;
    }
    if (payload.purpose === 'reset') {
      res.json({ otpToken: await sendPasswordResetOtp(payload.email) });
      return;
    }
    // A 'register' otpToken stays cryptographically valid for its full
    // OTP_EXPIRES_IN window even after the signup it belongs to completes
    // verification — otherwise resending against it here would mint a new
    // 'register' pending-code row for an already-verified account for no
    // reason (and, before pending_otps had a per-purpose key, could even
    // clobber an unrelated in-progress password reset for the same email).
    const user = getUserByEmail(payload.email);
    if (user?.verified) {
      res.status(400).json({ error: 'That account is already verified — log in instead.' });
      return;
    }
    res.json({ otpToken: await sendRegistrationOtp(payload.email) });
  } catch {
    res.status(400).json({ error: 'That verification session expired — start over.' });
  }
});

authRouter.post('/verify-otp', async (req: Request, res: Response) => {
  const { otpToken, code } = req.body ?? {};
  if (typeof otpToken !== 'string' || typeof code !== 'string' || !/^\d{6}$/.test(code)) {
    res.status(400).json({ error: 'Missing verification code.' });
    return;
  }

  let email: string;
  let purpose: string | undefined;
  let challenge: string | undefined;
  try {
    ({ email, purpose, challenge } = jwt.verify(otpToken, OTP_SECRET, { algorithms: ['HS256'] }) as { email: string; purpose?: string; challenge?: string });
  } catch {
    res.status(400).json({ error: 'That verification session expired — start over.' });
    return;
  }
  if (purpose !== 'register' || typeof email !== 'string') {
    res.status(400).json({ error: 'That verification session expired — start over.' });
    return;
  }

  const pending = getPendingOtp(email, 'register');
  if (!pending || pending.expires_at < Date.now() || pending.challenge_id !== (challenge ?? null)) {
    // Burn roughly the same time a real comparison would take (see
    // DUMMY_OTP_HASH) so this branch isn't distinguishable from "wrong
    // code" by response latency.
    await verifyOtpHash(code, DUMMY_OTP_HASH);
    res.status(400).json({ error: 'That code expired — request a new one.' });
    return;
  }

  // Increment (synchronous, before the async bcrypt.compare below) so the
  // attempt is counted regardless of how many requests for this email are
  // in flight concurrently — otherwise the 6-digit code space is brute-forceable.
  if (incrementOtpAttempts(email, 'register') > MAX_OTP_ATTEMPTS) {
    clearPendingOtp(email, 'register');
    res.status(400).json({ error: 'Too many incorrect attempts — request a new code.' });
    return;
  }

  const matches = await verifyOtpHash(code, pending.code_hash);
  if (!matches) {
    res.status(400).json({ error: 'Incorrect code.' });
    return;
  }

  // Atomic single-use claim: if a concurrent request already consumed this
  // code (or it was replaced by a resend) between our read and here, this
  // fails and we must not proceed.
  const user = db.transaction(() => {
    const current = getUserByEmail(email);
    if (!current || current.verified || !claimPendingOtp(email, 'register', pending.code_hash)) {return undefined;}
    markUserVerified(email);
    return getUserByEmail(email);
  })();
  if (!user) {
    res.status(400).json({ error: 'That code expired — request a new one.' });
    return;
  }

  res.json(sessionResponse(user, req.body.sessionVersion, req.body.device));
});

authRouter.post('/forgot-password', async (req: Request, res: Response) => {
  const { email } = req.body ?? {};
  if (typeof email !== 'string' || email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    res.status(400).json({ error: 'Enter a valid email.' });
    return;
  }
  // Checked for every email uniformly, before knowing whether the account
  // exists — so the rate limit itself can't become a new existence oracle.
  if (!enforceLimit(res, otpIpLimiter.check(requestIp(req)))) {return;}
  if (!otpRequestAllowed(email)) {
    res.status(429).json({ error: 'Too many requests — try again later.' });
    return;
  }
  try {
    const otpToken = await sendPasswordResetOtp(email.toLowerCase());
    res.json({ otpToken });
  } catch {
    res.status(502).json({ error: 'Could not send the reset email. Try again shortly.' });
  }
});

authRouter.post('/reset-password', async (req: Request, res: Response) => {
  const { otpToken, code, newPassword } = req.body ?? {};
  if (
    typeof otpToken !== 'string' || typeof code !== 'string' || !/^\d{6}$/.test(code) ||
    typeof newPassword !== 'string' || newPassword.length < 8 || passwordTooLong(newPassword)
  ) {
    res.status(400).json({ error: `Enter the code and a new password (8-${MAX_PASSWORD_BYTES} bytes).` });
    return;
  }

  let email: string;
  let purpose: string | undefined;
  let challenge: string | undefined;
  try {
    ({ email, purpose, challenge } = jwt.verify(otpToken, OTP_SECRET, { algorithms: ['HS256'] }) as { email: string; purpose?: string; challenge?: string });
  } catch {
    res.status(400).json({ error: 'That reset session expired — start over.' });
    return;
  }
  if (purpose !== 'reset' || typeof email !== 'string') {
    res.status(400).json({ error: 'That reset session expired — start over.' });
    return;
  }

  // A pending 'reset' row only ever exists for a real, verified account (see
  // sendPasswordResetOtp) — so "no pending code" and "wrong code" used to be
  // distinguishable (different error text), which leaked whether the
  // account exists/is verified to anyone who could get an otpToken minted
  // for it (trivial: /forgot-password mints one for any email). Every
  // failure branch from here on shares this one message so that signal is
  // gone.
  const invalidCode = () => res.status(400).json({ error: 'Incorrect or expired code.' });

  const pending = getPendingOtp(email, 'reset');
  if (!pending || pending.expires_at < Date.now() || pending.challenge_id !== (challenge ?? null)) {
    // See /verify-otp: keeps this branch's latency close to the real
    // comparison path below, so response timing can't reveal whether a
    // pending reset code exists for this email (i.e. whether the account
    // exists and is verified).
    await verifyOtpHash(code, DUMMY_OTP_HASH);
    invalidCode();
    return;
  }

  // See /verify-otp: counted synchronously so concurrent requests can't each
  // get their own free guesses at the code.
  if (incrementOtpAttempts(email, 'reset') > MAX_OTP_ATTEMPTS) {
    clearPendingOtp(email, 'reset');
    res.status(400).json({ error: 'Too many incorrect attempts — request a new code.' });
    return;
  }

  const matches = await verifyOtpHash(code, pending.code_hash);
  if (!matches) {
    invalidCode();
    return;
  }

  // Atomic single-use claim — without this, two requests that both pass the
  // bcrypt.compare above (e.g. raced before either deleted the row) could
  // both go on to set a password from the same one-time code.
  const passwordHash = await hashPassword(newPassword);
  const updatedUser = db.transaction(() => {
    const user = getUserByEmail(email);
    if (!user?.verified || !claimPendingOtp(email, 'reset', pending.code_hash)) {return undefined;}
    updateUserPassword(email, passwordHash);
    return getUserByEmail(email);
  })();
  if (!updatedUser) {
    invalidCode();
    return;
  }

  // Changing the password hash doesn't touch tokens already issued under
  // the old one, so without this, previously issued mobile/admin tokens —
  // and any WebSocket that authenticated at connect time — would keep
  // working until they separately expire or reconnect.
  notifySessionRevoked(updatedUser.id);
  res.json(sessionResponse(updatedUser, req.body.sessionVersion, req.body.device));
});

authRouter.post('/login', async (req: Request, res: Response) => {
  const { email, password } = req.body ?? {};
  if (typeof email !== 'string' || email.length > 254 || typeof password !== 'string' || passwordTooLong(password)) {
    res.status(400).json({ error: 'Enter your email and password.' });
    return;
  }
  if (!checkLoginLimit(req, res, email)) {return;}
  const user = await authenticateUser(email, password);
  if (!user) {
    res.status(401).json({ error: 'Incorrect email or password.' });
    return;
  }
  if (!user.verified) {
    res.status(403).json({ error: 'Verify your email before logging in.' });
    return;
  }
  resetLoginLimit(email);
  res.json(sessionResponse(user, req.body.sessionVersion, req.body.device));
});

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  const token = header?.startsWith('Bearer ') ? header.slice(7) : undefined;
  if (!token) {
    res.status(401).json({ error: 'Not authenticated.' });
    return;
  }
  let session: VerifiedSession | null;
  try {
    session = verifySessionToken(token);
  } catch {
    res.status(503).json({ error: 'Could not verify your session right now.' });
    return;
  }
  if (!session) {
    res.status(401).json({ error: 'Session expired — log in again.' });
    return;
  }
  (req as Request & { userId: string; authSession: VerifiedSession }).userId = session.userId;
  (req as Request & { authSession: VerifiedSession }).authSession = session;
  next();
}

export type VerifiedSession = { userId: string; expiresAt: number; sessionId?: string };

// Exported separately (not just via requireAuth) so the WebSocket handshake,
// which has no Express req/res, can validate the same tokens. Also checks
// password_changed_at so a reset invalidates tokens handed to new WebSocket
// connections, not just HTTP requests. Returns expiresAt (ms) too — unlike
// an HTTP request, which is re-checked on every call, a WebSocket is
// validated once at connect time and then stays open indefinitely; the
// caller needs the expiry to periodically re-check long-lived connections
// against it rather than trusting the connect-time check forever.
export function verifySessionToken(token: string): VerifiedSession | null {
  if (token.length > 4096) return null;
  let payload: jwt.JwtPayload;
  try {
    const decoded = jwt.verify(token, AUTH_SECRET, { algorithms: ['HS256'] });
    if (typeof decoded !== 'object') return null;
    payload = decoded;
  } catch {
    return null;
  }
  if (typeof payload.sub !== 'string' || typeof payload.exp !== 'number') return null;
  const user = getUserById(payload.sub);
  if (!user?.verified || !tokenMatchesCurrentPassword(user, payload.pwdAt)) return null;
  if (payload.sid !== undefined) {
    if (typeof payload.sid !== 'string') return null;
    const session = getSession(payload.sid);
    if (!session || session.user_id !== user.id || session.expires_at <= Date.now() ||
        session.password_changed_at !== user.password_changed_at) return null;
  }
  if (REQUIRE_SESSION_V2 && payload.sid === undefined) return null;
  return { userId: user.id, expiresAt: payload.exp * 1000, sessionId: payload.sid };
}

function pruneTickets(now = Date.now()): void {
  for (const [ticket, entry] of socketTickets) {if (entry.expiresAt <= now) {socketTickets.delete(ticket);}}
}
setInterval(pruneTickets, SOCKET_TICKET_TTL).unref();

export function consumeSocketTicket(ticket: string): VerifiedSession | null {
  const entry = socketTickets.get(ticket);
  socketTickets.delete(ticket);
  return entry && entry.expiresAt > Date.now() ? verifySessionToken(entry.token) : null;
}

authRouter.post('/socket-ticket', requireAuth, (req, res) => {
  const { userId } = (req as Request & { authSession: VerifiedSession }).authSession;
  if (!enforceLimit(res, socketTicketLimiter.check(userId))) return;
  pruneTickets();
  if (socketTickets.size >= 3000) {res.status(503).json({ error: 'Connection capacity reached.' }); return;}
  const ticket = randomBytes(32).toString('base64url');
  socketTickets.set(ticket, { token: req.headers.authorization!.slice(7), expiresAt: Date.now() + SOCKET_TICKET_TTL });
  res.json({ ticket });
});

authRouter.post('/refresh', (req, res) => {
  const { refreshToken } = req.body ?? {};
  if (typeof refreshToken !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(refreshToken)) {res.sendStatus(401); return;}
  const oldHash = refreshHash(refreshToken);
  const current = getSessionByHash(oldHash);
  const session = current ?? getSessionByPreviousHash(oldHash);
  const user = session && getUserById(session.user_id);
  if (!session || !user?.verified || session.expires_at <= Date.now() || user.password_changed_at !== session.password_changed_at) {
    res.status(401).json({ error: 'Session expired — log in again.' });
    return;
  }
  const newToken = createHmac('sha256', AUTH_SECRET).update(`refresh-rotation:${refreshToken}`).digest('base64url');
  if (current) {
    if (!rotateSession(session.id, oldHash, refreshHash(newToken))) {res.sendStatus(401); return;}
  } else if (!session.rotated_at || Date.now() - session.rotated_at > REFRESH_RETRY_GRACE_MS || session.refresh_hash !== refreshHash(newToken)) {
    revokeSession(session.id);
    notifySessionRevoked(user.id, session.id);
    res.sendStatus(401);
    return;
  }
  res.json({ token: issueAccessToken(user, session.id), refreshToken: newToken, expiresIn: ACCESS_TOKEN_SECONDS,
    user: { id: user.id, username: user.username, email: user.email } });
});

authRouter.post('/logout', (req, res) => {
  const { refreshToken } = req.body ?? {};
  const stored = typeof refreshToken === 'string' && /^[A-Za-z0-9_-]{43}$/.test(refreshToken)
    ? getSessionByHash(refreshHash(refreshToken)) ?? getSessionByPreviousHash(refreshHash(refreshToken)) : undefined;
  const access = req.headers.authorization?.startsWith('Bearer ')
    ? verifySessionToken(req.headers.authorization.slice(7)) : null;
  const sessionId = stored?.id ?? access?.sessionId;
  const userId = stored?.user_id ?? access?.userId;
  if (sessionId && userId) {
    revokeSession(sessionId);
    notifySessionRevoked(userId, sessionId);
  }
  res.sendStatus(204);
});

authRouter.get('/sessions', requireAuth, (req, res) => {
  const session = (req as Request & { authSession: VerifiedSession }).authSession;
  if (!session.sessionId) {res.status(409).json({ error: 'Sign in again to manage devices.' }); return;}
  res.json({ sessions: getDeviceSessions(session.userId).map((device) => ({ ...device, current: device.id === session.sessionId })) });
});

authRouter.post('/sessions/:id/revoke', requireAuth, (req, res) => {
  const session = (req as Request & { authSession: VerifiedSession }).authSession;
  if (!session.sessionId) {res.status(409).json({ error: 'Sign in again to manage devices.' }); return;}
  const id = req.params.id;
  if (typeof id !== 'string' || !/^[A-Za-z0-9_-]{24}$/.test(id)) {res.sendStatus(400); return;}
  if (!revokeDeviceSession(session.userId, id)) {res.sendStatus(404); return;}
  notifySessionRevoked(session.userId, id);
  res.sendStatus(204);
});
