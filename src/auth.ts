import bcrypt from 'bcryptjs';
import type { NextFunction, Request, Response } from 'express';
import { Router } from 'express';
import jwt from 'jsonwebtoken';
import { nanoid } from 'nanoid';

import {
  clearPendingOtp,
  getPendingOtp,
  getUserByEmail,
  getUserByUsername,
  insertUnverifiedUser,
  markUserVerified,
  setPendingOtp,
} from './db.js';
import { sendOtpEmail } from './mailer.js';

const OTP_SECRET = process.env.OTP_VALIDATION_TOKEN_SECRET!;
const OTP_EXPIRES_IN = process.env.OTP_VALIDATION_TOKEN_EXPIRE_IN ?? '10m';
const AUTH_SECRET = process.env.AUTH_TOKEN_SECRET!;
const AUTH_EXPIRES_IN = process.env.AUTH_TOKEN_EXPIRE_IN ?? '30d';
const OTP_TTL_MS = 10 * 60 * 1000;

if (!OTP_SECRET || !AUTH_SECRET) {
  throw new Error('OTP_VALIDATION_TOKEN_SECRET and AUTH_TOKEN_SECRET must be set (see .env)');
}

const randomOtp = (): string => String(Math.floor(100000 + Math.random() * 900000));

function issueSessionToken(userId: string): string {
  return jwt.sign({ sub: userId }, AUTH_SECRET, { expiresIn: AUTH_EXPIRES_IN } as jwt.SignOptions);
}

async function sendRegistrationOtp(email: string): Promise<string> {
  const code = randomOtp();
  const codeHash = await bcrypt.hash(code, 10);
  setPendingOtp(email, codeHash, Date.now() + OTP_TTL_MS);
  await sendOtpEmail(email, code);
  return jwt.sign({ email, purpose: 'register' }, OTP_SECRET, {
    expiresIn: OTP_EXPIRES_IN,
  } as jwt.SignOptions);
}

export const authRouter = Router();

authRouter.post('/register', async (req: Request, res: Response) => {
  const { username, email, password } = req.body ?? {};
  if (
    typeof username !== 'string' || username.trim().length < 3 ||
    typeof email !== 'string' || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ||
    typeof password !== 'string' || password.length < 8
  ) {
    res.status(400).json({ error: 'Enter a username (3+ chars), a valid email, and an 8+ character password.' });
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
    if (!existingByEmail) {
      insertUnverifiedUser(nanoid(), username, email.toLowerCase(), passwordHash);
    }
    const otpToken = await sendRegistrationOtp(email.toLowerCase());
    res.json({ otpToken });
  } catch (err) {
    res.status(502).json({ error: 'Could not send the verification email. Try again shortly.' });
  }
});

authRouter.post('/resend-otp', async (req: Request, res: Response) => {
  const { otpToken } = req.body ?? {};
  try {
    const payload = jwt.verify(otpToken, OTP_SECRET) as { email: string };
    const newToken = await sendRegistrationOtp(payload.email);
    res.json({ otpToken: newToken });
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
  try {
    ({ email } = jwt.verify(otpToken, OTP_SECRET) as { email: string });
  } catch {
    res.status(400).json({ error: 'That verification session expired — start over.' });
    return;
  }

  const pending = getPendingOtp(email);
  if (!pending || pending.expires_at < Date.now()) {
    res.status(400).json({ error: 'That code expired — request a new one.' });
    return;
  }
  const matches = await bcrypt.compare(code, pending.code_hash);
  if (!matches) {
    res.status(400).json({ error: 'Incorrect code.' });
    return;
  }

  markUserVerified(email);
  clearPendingOtp(email);
  const user = getUserByEmail(email)!;
  res.json({
    token: issueSessionToken(user.id),
    user: { id: user.id, username: user.username, email: user.email },
  });
});

authRouter.post('/login', async (req: Request, res: Response) => {
  const { email, password } = req.body ?? {};
  if (typeof email !== 'string' || typeof password !== 'string') {
    res.status(400).json({ error: 'Enter your email and password.' });
    return;
  }
  const user = getUserByEmail(email.toLowerCase());
  if (!user || !(await bcrypt.compare(password, user.password_hash))) {
    res.status(401).json({ error: 'Incorrect email or password.' });
    return;
  }
  if (!user.verified) {
    res.status(403).json({ error: 'Verify your email before logging in.' });
    return;
  }
  res.json({
    token: issueSessionToken(user.id),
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
    const payload = jwt.verify(token, AUTH_SECRET) as { sub: string };
    (req as Request & { userId: string }).userId = payload.sub;
    next();
  } catch {
    res.status(401).json({ error: 'Session expired — log in again.' });
  }
}

// Exported separately (not just via requireAuth) so the WebSocket handshake,
// which has no Express req/res, can validate the same tokens.
export function verifySessionToken(token: string): string | null {
  try {
    const payload = jwt.verify(token, AUTH_SECRET) as { sub: string };
    return payload.sub;
  } catch {
    return null;
  }
}
