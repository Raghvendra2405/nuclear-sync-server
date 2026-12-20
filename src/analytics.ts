import { Router, type Request, type RequestHandler } from 'express';

import {
  ADMIN_SESSION_SECONDS,
  authenticateUser,
  checkLoginLimit,
  isAdminUser,
  issueAdminToken,
  requireAuth,
  resetLoginLimit,
  revokeAdminToken,
  verifyAdminToken,
} from './auth.js';
import { db, getUserById } from './db.js';
import { createRateLimiter, enforceLimit } from './rateLimit.js';
import { verifyAdminMfa } from './adminMfa.js';

const DAY_MS = 86_400_000;
const LATE_UPLOAD_MS = 5 * 60_000;
const BATCH_LIMIT = 100;
const ADMIN_COOKIE = 'nuclear_admin';
const COOKIE_PATH = '/analytics';
const SEGMENT_RETENTION_DAYS = 180;
const INGEST_LIMIT = createRateLimiter(60_000, 20, 10_000);
const MAX_SESSIONS_PER_DAY = 500;

type Segment = {
  sessionId: string;
  day: number;
  startedAt: number;
  endedAt: number;
  listeningMs: number;
};

type SocketMetrics = { connections: number; connectedUsers: number; activeRooms: number };

db.exec(`
  CREATE TABLE IF NOT EXISTS analytics_days (
    day INTEGER NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    listening_ms INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (day, user_id)
  ) WITHOUT ROWID;
  CREATE TABLE IF NOT EXISTS analytics_segments (
    day INTEGER NOT NULL,
    user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
    session_id TEXT NOT NULL,
    started_at INTEGER NOT NULL,
    ended_at INTEGER NOT NULL,
    listening_ms INTEGER NOT NULL,
    late INTEGER NOT NULL,
    PRIMARY KEY (day, user_id, session_id)
  ) WITHOUT ROWID;
  CREATE INDEX IF NOT EXISTS analytics_segment_user ON analytics_segments (user_id);
  CREATE INDEX IF NOT EXISTS analytics_segment_session ON analytics_segments (user_id, session_id, day);
  CREATE INDEX IF NOT EXISTS analytics_daily_user ON analytics_days (user_id);
  CREATE INDEX IF NOT EXISTS analytics_signup_date ON users (created_at);
`);

const getSegment = db.prepare<[number, string, string], { listening_ms: number }>(
  'SELECT listening_ms FROM analytics_segments WHERE day = ? AND user_id = ? AND session_id = ?',
);
const upsertSegment = db.prepare(`
  INSERT INTO analytics_segments (day, user_id, session_id, started_at, ended_at, listening_ms, late)
  VALUES (?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT (day, user_id, session_id) DO UPDATE SET
    started_at = MIN(started_at, excluded.started_at),
    ended_at = MAX(ended_at, excluded.ended_at),
    listening_ms = excluded.listening_ms,
    late = MAX(late, excluded.late)
`);
const addToDay = db.prepare(`
  INSERT INTO analytics_days (day, user_id, listening_ms) VALUES (?, ?, ?)
  ON CONFLICT (day, user_id) DO UPDATE SET listening_ms = MIN(${DAY_MS}, listening_ms + excluded.listening_ms)
`);
const countDaySegments = db.prepare<[number, string], { count: number }>(
  'SELECT COUNT(*) AS count FROM analytics_segments WHERE day = ? AND user_id = ?',
);
const cleanupSegments = db.prepare('DELETE FROM analytics_segments WHERE day < ?');
function pruneSegments(): void { cleanupSegments.run(Math.floor(Date.now() / DAY_MS) - SEGMENT_RETENTION_DAYS); }
pruneSegments();
setInterval(pruneSegments, 24 * 60 * 60_000).unref();

const ingest = db.transaction((userId: string, days: number[], segments: Segment[], receivedAt: number) => {
  for (const day of days) {addToDay.run(day, userId, 0);}
  const oldestSegmentDay = Math.floor(receivedAt / DAY_MS) - SEGMENT_RETENTION_DAYS;
  for (const segment of segments) {
    if (segment.day < oldestSegmentDay) {continue;}
    const previous = getSegment.get(segment.day, userId, segment.sessionId)?.listening_ms ?? 0;
    if (segment.listeningMs <= previous) {continue;}
    if (previous === 0 && countDaySegments.get(segment.day, userId)!.count >= MAX_SESSIONS_PER_DAY) {continue;}
    const late = Number(receivedAt - segment.endedAt >= LATE_UPLOAD_MS);
    upsertSegment.run(segment.day, userId, segment.sessionId, segment.startedAt, segment.endedAt, segment.listeningMs, late);
    addToDay.run(segment.day, userId, segment.listeningMs - previous);
  }
});

const usersQuery = db.prepare<
  [{ today: number; week: number; month: number; year: number; now: number }],
  { total: number; verified: number; today: number; week: number; month: number; year: number }
>(`
  SELECT COUNT(*) AS total,
    COUNT(CASE WHEN verified = 1 THEN 1 END) AS verified,
    COUNT(CASE WHEN created_at >= @today THEN 1 END) AS today,
    COUNT(CASE WHEN created_at >= @week THEN 1 END) AS week,
    COUNT(CASE WHEN created_at >= @month THEN 1 END) AS month,
    COUNT(CASE WHEN created_at >= @year THEN 1 END) AS year
  FROM users WHERE created_at <= @now
`);

const audienceQuery = db.prepare<[number, number, number, number], {
  daily: number; weekly: number; monthly: number; listeners: number; listeningMs: number;
}>(`
  SELECT COUNT(DISTINCT CASE WHEN day >= ? THEN user_id END) AS daily,
    COUNT(DISTINCT CASE WHEN day >= ? THEN user_id END) AS weekly,
    COUNT(DISTINCT user_id) AS monthly,
    COUNT(DISTINCT CASE WHEN listening_ms > 0 THEN user_id END) AS listeners,
    COALESCE(SUM(listening_ms), 0) AS listeningMs
  FROM analytics_days WHERE day BETWEEN ? AND ?
`);

const sessionQuery = db.prepare<[number, number], { count: number; late: number }>(`
  SELECT COUNT(*) AS count, COALESCE(SUM(late), 0) AS late
  FROM (
    SELECT MAX(late) AS late FROM analytics_segments
    WHERE day BETWEEN ? AND ? GROUP BY user_id, session_id
  )
`);
// A session that crosses the 30-day cutoff (or UTC midnight, per that same
// crossing rule) has its segments split across more than one `day` row.
// Filtering WHERE day BETWEEN ? AND ? before GROUP BY would drop whichever
// of those rows falls outside the window and then aggregate only what's
// left — reporting a startedAt that's too late and a listeningMs that's too
// short for the *whole* session. Instead, the window only decides which
// sessions are eligible (touched it at all); once a session qualifies, the
// aggregation reads all of its segment rows, in or out of the window.
const recentQuery = db.prepare<[number, number], {
  startedAt: number; endedAt: number; listeningMs: number; late: number;
}>(`
  WITH eligible AS (
    SELECT DISTINCT user_id, session_id FROM analytics_segments WHERE day BETWEEN ? AND ?
  )
  SELECT MIN(s.started_at) AS startedAt, MAX(s.ended_at) AS endedAt,
    SUM(s.listening_ms) AS listeningMs, MAX(s.late) AS late
  FROM analytics_segments s
  JOIN eligible e ON e.user_id = s.user_id AND e.session_id = s.session_id
  GROUP BY s.user_id, s.session_id ORDER BY endedAt DESC LIMIT 8
`);

const dailySignups = db.prepare<[number, number], { day: number; count: number }>(`
  SELECT CAST(created_at / 86400000 AS INTEGER) AS day, COUNT(*) AS count
  FROM users WHERE created_at BETWEEN ? AND ? GROUP BY day
`);
const dailyActivity = db.prepare<[number, number], { day: number; count: number }>(`
  SELECT day, COUNT(*) AS count FROM analytics_days WHERE day BETWEEN ? AND ? GROUP BY day
`);
const firstActivityDay = db.prepare<[], { day: number | null }>('SELECT MIN(day) AS day FROM analytics_days');

function snapshot(socketMetrics: SocketMetrics, now = Date.now()) {
  const date = new Date(now);
  const day = Math.floor(now / DAY_MS);
  const first = day - 29;
  const dayStart = day * DAY_MS;
  const weekStart = dayStart - (date.getUTCDay() + 6) % 7 * DAY_MS;
  const users = usersQuery.get({
    today: dayStart,
    week: weekStart,
    month: Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), 1),
    year: Date.UTC(date.getUTCFullYear(), 0, 1),
    now,
  })!;
  const { listeners, listeningMs, ...active } = audienceQuery.get(day, day - 6, first, day)!;
  const sessions = sessionQuery.get(first, day)!;
  const signupByDay = new Map(dailySignups.all(first * DAY_MS, now).map((row) => [row.day, row.count]));
  const activeByDay = new Map(dailyActivity.all(first, day).map((row) => [row.day, row.count]));
  return {
    generatedAt: now,
    activitySinceDay: firstActivityDay.get()!.day,
    users,
    active,
    listening: {
      listeners,
      listeningMs,
      sessions: sessions.count,
      lateSessions: sessions.late,
      averagePerListenerMs: listeners ? Math.round(listeningMs / listeners) : null,
      averageSessionMs: sessions.count ? Math.round(listeningMs / sessions.count) : null,
    },
    live: { ...socketMetrics, uptimeSeconds: Math.floor(process.uptime()) },
    trend: Array.from({ length: 30 }, (_, index) => {
      const day = first + index;
      return { day, signups: signupByDay.get(day) ?? 0, active: activeByDay.get(day) ?? 0 };
    }),
    recentSessions: recentQuery.all(first, day).map(({ late, ...session }) => ({ ...session, late: late === 1 })),
  };
}

function parseActivity(raw: unknown, firstDay: number, now: number) {
  if (!raw || typeof raw !== 'object' || !('days' in raw) || !('segments' in raw)) {return null;}
  const { days, segments } = raw;
  if (!Array.isArray(days) || days.length > BATCH_LIMIT ||
      !Array.isArray(segments) || segments.length > BATCH_LIMIT) {return null;}

  const lastDay = Math.floor((now + LATE_UPLOAD_MS) / DAY_MS);
  const isDay = (day: unknown): day is number =>
    typeof day === 'number' && Number.isInteger(day) && day >= firstDay && day <= lastDay;

  if (!days.every(isDay)) {return null;}
  const parsed: Segment[] = [];
  for (const item of segments) {
    if (!item || typeof item !== 'object') {return null;}
    const { sessionId, day, startedAt, endedAt, listeningMs } = item;
    if (typeof sessionId !== 'string' || !/^[a-z0-9-]{10,80}$/.test(sessionId) || !isDay(day) ||
        !Number.isSafeInteger(startedAt) || !Number.isSafeInteger(endedAt) ||
        startedAt < day * DAY_MS || endedAt > (day + 1) * DAY_MS || endedAt > now + LATE_UPLOAD_MS ||
        !Number.isSafeInteger(listeningMs) || listeningMs <= 0 || listeningMs > endedAt - startedAt) {
      return null;
    }
    parsed.push({ sessionId, day, startedAt, endedAt, listeningMs });
  }
  return { days, segments: parsed };
}

function localDevelopmentRequest(req: Request): boolean {
  const address = req.socket.remoteAddress;
  return process.env.NODE_ENV !== 'production' &&
    (address === '127.0.0.1' || address === '::1' || address === '::ffff:127.0.0.1') &&
    !req.get('X-Forwarded-Proto') && !req.get('X-Forwarded-For');
}

export const analyticsTransport: RequestHandler = (req, res, next) => {
  res.set('Cache-Control', 'no-store');
  if (req.secure || localDevelopmentRequest(req)) {next(); return;}
  res.status(403).json({ error: 'Analytics requires HTTPS.' });
};

function readAdminCookie(req: Request): string | undefined {
  return req.headers.cookie?.split(';').map((item) => item.trim())
    .find((item) => item.startsWith(ADMIN_COOKIE + '='))?.slice(ADMIN_COOKIE.length + 1);
}

export function createAnalyticsRouter(liveMetrics: () => SocketMetrics): Router {
  const router = Router();
  let cachedSnapshot: ReturnType<typeof snapshot> | undefined;

  router.use(analyticsTransport);

  router.post('/ingest', requireAuth, (req, res) => {
    const userId = (req as Request & { userId?: string }).userId;
    const user = userId ? getUserById(userId) : undefined;
    if (user?.verified !== 1) {res.sendStatus(403); return;}
    if (!enforceLimit(res, INGEST_LIMIT.check(user.id))) {return;}
    const now = Date.now();
    const batch = parseActivity(req.body, Math.floor(user.created_at / DAY_MS), now);
    if (!batch) {res.status(400).json({ error: 'Invalid activity batch.' }); return;}
    ingest(user.id, batch.days, batch.segments, now);
    res.sendStatus(204);
  });

  router.post('/login', async (req, res) => {
    const { email, password, code } = req.body ?? {};
    if (typeof email !== 'string' || email.length > 254 || typeof password !== 'string' || password.length > 1_024) {
      res.status(400).json({ error: 'Enter your email address and password.' });
      return;
    }
    if (!checkLoginLimit(req, res, email)) {return;}
    const user = await authenticateUser(email.trim(), password);
    if (!user || !isAdminUser(user) || !verifyAdminMfa(user, code)) {
      res.status(401).json({ error: 'Check your admin credentials and authenticator code.' });
      return;
    }
    resetLoginLimit(email);
    res.cookie(ADMIN_COOKIE, issueAdminToken(user), {
      httpOnly: true,
      sameSite: 'strict',
      secure: req.secure,
      path: COOKIE_PATH,
      maxAge: ADMIN_SESSION_SECONDS * 1000,
    });
    res.sendStatus(204);
  });

  router.post('/logout', (req, res) => {
    const token = readAdminCookie(req);
    if (token) {revokeAdminToken(token);}
    res.clearCookie(ADMIN_COOKIE, { path: COOKIE_PATH, httpOnly: true, sameSite: 'strict', secure: req.secure });
    res.sendStatus(204);
  });

  router.get('/dashboard', (req, res) => {
    const token = readAdminCookie(req);
    const userId = token ? verifyAdminToken(token) : null;
    const user = userId ? getUserById(userId) : undefined;
    if (!user || !isAdminUser(user)) {
      res.status(401).json({ error: 'Sign in with an approved admin account.' });
      return;
    }
    if (!cachedSnapshot || Date.now() - cachedSnapshot.generatedAt > 5000) {cachedSnapshot = snapshot(liveMetrics());}
    res.json({ ...cachedSnapshot, live: { ...liveMetrics(), uptimeSeconds: Math.floor(process.uptime()) } });
  });

  return router;
}
