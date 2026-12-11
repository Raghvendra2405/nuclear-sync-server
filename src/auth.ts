import { createHmac, randomInt } from 'node:crypto';
import bcrypt from 'bcryptjs';
import type { NextFunction, Request, Response } from 'express';
import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { nanoid } from 'nanoid';

import {
  claimPendingOtp,
  clearPendingOtp,
  getPendingOtp,
  getUserByEmail,
  getUserById,
  getUserByUsername,
  incrementOtpAttempts,
  insertUnverifiedUser,
  markUserVerified,
  setPendingOtp,
  updateUnverifiedUser,
  updateUserPassword,
  type UserRow,
} from './db.js';
import { sendOtpEmail, sendPasswordResetEmail } from './mailer.js';
import { createRateLimiter } from './rateLimit.js';

const MAX_OTP_ATTEMPTS = 5;

// A real pending-code comparison costs one bcrypt.compare (~tens of ms); the
// "no pending code for this email/purpose" branch used to skip straight to
// a response, so an attacker could tell the two cases apart purely by
// response latency — the same kind of account-existence oracle fixed
// elsewhere via identical response bodies, resurfacing through timing
// instead of text. Comparing against this fixed dummy hash on that branch
// keeps its cost in the same ballpark regardless of which case it is.
const DUMMY_OTP_HASH = bcrypt.hashSync('otp-timing-padding', 10);

const AUTH_LOGIN_WINDOW_MS = 10 * 60 * 1000;
// /auth/login and /analytics/login check the same password hash
// (authenticateUser), so a limiter on only one of them is trivially
// bypassed by brute-forcing through the other door instead.
const authLoginLimiter = createRateLimiter(AUTH_LOGIN_WINDOW_MS, 10);

// Caps how often a code can be (re)requested for a given email. Without
// this, the per-code attempt limit above is trivially bypassed: request a
// fresh code (setPendingOtp resets attempts to 0) as many times as needed
// for more guesses.
const OTP_REQUEST_WINDOW_MS = 10 * 60 * 1000;
const MAX_OTP_REQUESTS_PER_WINDOW = 3;
const otpRequestCounts = new Map<string, { count: number; expiresAt: number }>();

function otpRequestAllowed(email: string): boolean {
  const now = Date.now();
  const key = email.toLowerCase();
  let entry = otpRequestCounts.get(key);
  if (!entry || entry.expiresAt <= now) {
    if (otpRequestCounts.size >= 10_000) {
      for (const [k, v] of otpRequestCounts) {
        if (v.expiresAt <= now) {otpRequestCounts.delete(k);}
      }
    }
    entry = { count: 0, expiresAt: now + OTP_REQUEST_WINDOW_MS };
    otpRequestCounts.set(key, entry);
  }
  entry.count++;
  return entry.count <= MAX_OTP_REQUESTS_PER_WINDOW;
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
const adminEmails = new Set(
  (process.env.ADMIN_EMAILS ?? '').split(',').map((email) => email.trim().toLowerCase()).filter(Boolean),
);

if (!OTP_SECRET || !AUTH_SECRET) {
  throw new Error('OTP_VALIDATION_TOKEN_SECRET and AUTH_TOKEN_SECRET must be set (see .env)');
}

export function isAdminUser(user: UserRow): boolean {
  return user.verified === 1 && adminEmails.has(user.email.toLowerCase());
}

const adminSecret = createHmac('sha256', AUTH_SECRET).update('nuclear-analytics-v1').digest();
export const ADMIN_SESSION_SECONDS = 2 * 60 * 60;

// Embedding password_changed_at in the token (and rejecting any token whose
// value doesn't match the user's current one) means a password reset
// invalidates every token issued before it, not just ones that have
// literally expired — otherwise a stolen/old admin or session token keeps
// working for its full lifetime regardless of password changes.
export function issueAdminToken(user: UserRow): string {
  return jwt.sign({ sub: user.id, pwdAt: user.password_changed_at }, adminSecret, {
    algorithm: 'HS256',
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
    if (typeof payload !== 'object' || typeof payload.sub !== 'string') {return null;}
    const user = getUserById(payload.sub);
    if (!user || !tokenMatchesCurrentPassword(user, payload.pwdAt)) {return null;}
    return payload.sub;
  } catch {
    return null;
  }
}

export async function authenticateUser(email: string, password: string): Promise<UserRow | undefined> {
  const user = getUserByEmail(email.toLowerCase());
  return user && await bcrypt.compare(password, user.password_hash) ? user : undefined;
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

// Lets server.ts close any already-open WebSocket for a user as soon as
// their password changes — the auth check on those sockets only ran once at
// connect time, so without this they'd stay authenticated under the old
// password until the client happens to reconnect.
type SessionRevokedListener = (userId: string) => void;
const sessionRevokedListeners: SessionRevokedListener[] = [];
export function onSessionRevoked(listener: SessionRevokedListener): void {
  sessionRevokedListeners.push(listener);
}
function notifySessionRevoked(userId: string): void {
  for (const listener of sessionRevokedListeners) {listener(userId);}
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
  const codeHash = await bcrypt.hash(code, 10);
  onBeforeCommit?.();
  setPendingOtp(email, codeHash, Date.now() + OTP_TTL_MS, 'register');
  await sendOtpEmail(email, code);
  return jwt.sign({ email, purpose: 'register' }, OTP_SECRET, {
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
  const codeHash = await bcrypt.hash(code, 10);
  if (user?.verified) {
    setPendingOtp(email, codeHash, Date.now() + OTP_TTL_MS, 'reset');
    sendPasswordResetEmail(email, code).catch((err) => {
      console.error('Failed to send password reset email', err);
    });
  }
  return jwt.sign({ email, purpose: 'reset' }, OTP_SECRET, {
    expiresIn: OTP_EXPIRES_IN,
  } as jwt.SignOptions);
}

export const authRouter = Router();

authRouter.post('/register', async (req: Request, res: Response) => {
  const { username, email, password } = req.body ?? {};
  if (
    typeof username !== 'string' || username.trim().length < 3 ||
    typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    typeof password !== 'string' || password.length < 8 || passwordTooLong(password)
  ) {
    res.status(400).json({ error: `Enter a username (3+ chars), a valid email, and a password between 8 and ${MAX_PASSWORD_BYTES} bytes.` });
    return;
  }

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
    const passwordHash = await bcrypt.hash(password, 10);
    const otpToken = await sendRegistrationOtp(email.toLowerCase(), () => {
      if (!existingByEmail) {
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
  try {
    const payload = jwt.verify(otpToken, OTP_SECRET) as { email: string; purpose?: string };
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
  if (typeof otpToken !== 'string' || typeof code !== 'string') {
    res.status(400).json({ error: 'Missing verification code.' });
    return;
  }

  let email: string;
  let purpose: string | undefined;
  try {
    ({ email, purpose } = jwt.verify(otpToken, OTP_SECRET) as { email: string; purpose?: string });
  } catch {
    res.status(400).json({ error: 'That verification session expired — start over.' });
    return;
  }
  if (purpose !== 'register') {
    res.status(400).json({ error: 'That verification session expired — start over.' });
    return;
  }

  const pending = getPendingOtp(email, 'register');
  if (!pending || pending.expires_at < Date.now()) {
    // Burn roughly the same time a real comparison would take (see
    // DUMMY_OTP_HASH) so this branch isn't distinguishable from "wrong
    // code" by response latency.
    await bcrypt.compare(code, DUMMY_OTP_HASH);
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

  const matches = await bcrypt.compare(code, pending.code_hash);
  if (!matches) {
    res.status(400).json({ error: 'Incorrect code.' });
    return;
  }

  // Atomic single-use claim: if a concurrent request already consumed this
  // code (or it was replaced by a resend) between our read and here, this
  // fails and we must not proceed.
  if (!claimPendingOtp(email, 'register', pending.code_hash)) {
    res.status(400).json({ error: 'That code expired — request a new one.' });
    return;
  }

  markUserVerified(email);
  const user = getUserByEmail(email)!;
  res.json({
    token: issueSessionToken(user),
    user: { id: user.id, username: user.username, email: user.email },
  });
});

authRouter.post('/forgot-password', async (req: Request, res: Response) => {
  const { email } = req.body ?? {};
  if (typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
    res.status(400).json({ error: 'Enter a valid email.' });
    return;
  }
  // Checked for every email uniformly, before knowing whether the account
  // exists — so the rate limit itself can't become a new existence oracle.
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
    typeof otpToken !== 'string' || typeof code !== 'string' ||
    typeof newPassword !== 'string' || newPassword.length < 8 || passwordTooLong(newPassword)
  ) {
    res.status(400).json({ error: `Enter the code and a new password (8-${MAX_PASSWORD_BYTES} bytes).` });
    return;
  }

  let email: string;
  let purpose: string | undefined;
  try {
    ({ email, purpose } = jwt.verify(otpToken, OTP_SECRET) as { email: string; purpose?: string });
  } catch {
    res.status(400).json({ error: 'That reset session expired — start over.' });
    return;
  }
  if (purpose !== 'reset') {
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
  if (!pending || pending.expires_at < Date.now()) {
    // See /verify-otp: keeps this branch's latency close to the real
    // comparison path below, so response timing can't reveal whether a
    // pending reset code exists for this email (i.e. whether the account
    // exists and is verified).
    await bcrypt.compare(code, DUMMY_OTP_HASH);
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

  const matches = await bcrypt.compare(code, pending.code_hash);
  if (!matches) {
    invalidCode();
    return;
  }

  // Atomic single-use claim — without this, two requests that both pass the
  // bcrypt.compare above (e.g. raced before either deleted the row) could
  // both go on to set a password from the same one-time code.
  if (!claimPendingOtp(email, 'reset', pending.code_hash)) {
    invalidCode();
    return;
  }

  // No pending 'reset' row is ever created for a nonexistent account (see
  // sendPasswordResetOtp), so this shouldn't normally happen — but fail the
  // same generic way rather than assuming and throwing.
  const user = getUserByEmail(email);
  if (!user) {
    invalidCode();
    return;
  }

  const passwordHash = await bcrypt.hash(newPassword, 10);
  updateUserPassword(email, passwordHash);
  const updatedUser = getUserByEmail(email)!;
  // Changing the password hash doesn't touch tokens already issued under
  // the old one, so without this, previously issued mobile/admin tokens —
  // and any WebSocket that authenticated at connect time — would keep
  // working until they separately expire or reconnect.
  notifySessionRevoked(updatedUser.id);
  res.json({
    token: issueSessionToken(updatedUser),
    user: { id: updatedUser.id, username: updatedUser.username, email: updatedUser.email },
  });
});

authRouter.post('/login', async (req: Request, res: Response) => {
  const { email, password } = req.body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string') {
    res.status(400).json({ error: 'Enter your email and password.' });
    return;
  }
  const key = req.ip ?? req.socket.remoteAddress ?? 'unknown';
  const limit = authLoginLimiter.check(key);
  if (!limit.allowed) {
    res.set('Retry-After', String(limit.retryAfterSeconds));
    res.status(429).json({ error: 'Too many sign-in attempts. Try again in a few minutes.' });
    return;
  }
  const user = await authenticateUser(email, password);
  if (!user) {
    res.status(401).json({ error: 'Incorrect email or password.' });
    return;
  }
  if (!user.verified) {
    res.status(403).json({ error: 'Verify your email before logging in.' });
    return;
  }
  authLoginLimiter.reset(key);
  res.json({
    token: issueSessionToken(user),
    user: { id: user.id, username: user.username, email: user.email },
  });
});

export function requireAuth(req: Request, res: Response, next: NextFunction): void {
  const header = req.headers.authorization;
  const token = header?.startsWith('Bearer ') ? header.slice(7) : undefined;
  if (!token) {
    res.status(401).json({ error: 'Not authenticated.' });
    return;
  }
  try {
    const payload = jwt.verify(token, AUTH_SECRET) as { sub: string; pwdAt?: number };
    const user = getUserById(payload.sub);
    if (!user || !tokenMatchesCurrentPassword(user, payload.pwdAt)) {
      res.status(401).json({ error: 'Session expired — log in again.' });
      return;
    }
    (req as Request & { userId: string }).userId = payload.sub;
    next();
  } catch {
    res.status(401).json({ error: 'Session expired — log in again.' });
  }
}

export type VerifiedSession = { userId: string; expiresAt: number };

// Exported separately (not just via requireAuth) so the WebSocket handshake,
// which has no Express req/res, can validate the same tokens. Also checks
// password_changed_at so a reset invalidates tokens handed to new WebSocket
// connections, not just HTTP requests. Returns expiresAt (ms) too — unlike
// an HTTP request, which is re-checked on every call, a WebSocket is
// validated once at connect time and then stays open indefinitely; the
// caller needs the expiry to periodically re-check long-lived connections
// against it rather than trusting the connect-time check forever.
export function verifySessionToken(token: string): VerifiedSession | null {
  try {
    const payload = jwt.verify(token, AUTH_SECRET) as { sub: string; pwdAt?: number; exp?: number };
    const user = getUserById(payload.sub);
    if (!user || !tokenMatchesCurrentPassword(user, payload.pwdAt) || typeof payload.exp !== 'number') {
      return null;
    }
    return { userId: payload.sub, expiresAt: payload.exp * 1000 };
  } catch {
    return null;
  }
}
