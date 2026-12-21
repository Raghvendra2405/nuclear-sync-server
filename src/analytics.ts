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
const INGEST_LIMIT = createRateLimiter(60_000, 20, 10_000);
const ADMIN_MFA_LIMIT = createRateLimiter(10 * 60_000, 10, 2_000);
const ADMIN_READ_LIMIT = createRateLimiter(60_000, 60, 2_000);
const ADMIN_EXPORT_LIMIT = createRateLimiter(60_000, 6, 2_000);
const MAX_SESSIONS_PER_DAY = 500;

type Segment = {
  sessionId: string;
  day: number;
  startedAt: number;
  endedAt: number;
  listeningMs: number;
  downloadedMs: number;
  streamedMs: number;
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

// Keep cumulative session-day summaries so late retries remain idempotent.
const columns = new Set((db.prepare('PRAGMA table_info(analytics_segments)').all() as { name: string }[]).map(row => row.name));
if (!columns.has('downloaded_ms')) {
  db.transaction(() => {
    db.exec(`
      ALTER TABLE analytics_segments ADD COLUMN downloaded_ms INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE analytics_segments ADD COLUMN streamed_ms INTEGER NOT NULL DEFAULT 0;
      ALTER TABLE analytics_segments ADD COLUMN last_received_at INTEGER;
      UPDATE analytics_days SET listening_ms = MAX(listening_ms, COALESCE((
        SELECT SUM(s.listening_ms) FROM analytics_segments s
        WHERE s.day = analytics_days.day AND s.user_id = analytics_days.user_id
      ), 0));
    `);
  })();
}
db.exec(`
  CREATE TABLE IF NOT EXISTS analytics_reporters (
    user_id TEXT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
    first_received_at INTEGER NOT NULL,
    last_received_at INTEGER NOT NULL
  ) WITHOUT ROWID;
  CREATE TABLE IF NOT EXISTS analytics_receipts (
    day INTEGER PRIMARY KEY,
    batches INTEGER NOT NULL,
    accepted_days INTEGER NOT NULL,
    accepted_segments INTEGER NOT NULL,
    duplicate_segments INTEGER NOT NULL,
    rejected_rows INTEGER NOT NULL,
    retry_rows INTEGER NOT NULL
  );
`);

const getSegment = db.prepare<[number, string, string], {
  listening_ms: number; downloaded_ms: number; streamed_ms: number;
}>('SELECT listening_ms, downloaded_ms, streamed_ms FROM analytics_segments WHERE day = ? AND user_id = ? AND session_id = ?');
const upsertSegment = db.prepare(`
  INSERT INTO analytics_segments (day, user_id, session_id, started_at, ended_at, listening_ms, late, downloaded_ms, streamed_ms, last_received_at)
  VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
  ON CONFLICT (day, user_id, session_id) DO UPDATE SET
    started_at = MIN(started_at, excluded.started_at),
    ended_at = MAX(ended_at, excluded.ended_at),
    listening_ms = excluded.listening_ms,
    downloaded_ms = excluded.downloaded_ms,
    streamed_ms = excluded.streamed_ms,
    late = MAX(late, excluded.late),
    last_received_at = excluded.last_received_at
`);
const updateSource = db.prepare(`
  UPDATE analytics_segments SET downloaded_ms = ?, streamed_ms = ?, last_received_at = ?
  WHERE day = ? AND user_id = ? AND session_id = ?
`);
const addToDay = db.prepare(`
  INSERT INTO analytics_days (day, user_id, listening_ms) VALUES (?, ?, ?)
  ON CONFLICT (day, user_id) DO UPDATE SET listening_ms = listening_ms + excluded.listening_ms
`);
const countDaySegments = db.prepare<[number, string], { count: number }>(
  'SELECT COUNT(*) AS count FROM analytics_segments WHERE day = ? AND user_id = ?',
);
const reportArrival = db.prepare(`
  INSERT INTO analytics_reporters VALUES (?, ?, ?)
  ON CONFLICT (user_id) DO UPDATE SET last_received_at = excluded.last_received_at
`);
const addReceipt = db.prepare(`
  INSERT INTO analytics_receipts VALUES (?, 1, ?, ?, ?, ?, ?)
  ON CONFLICT (day) DO UPDATE SET batches = batches + 1,
    accepted_days = accepted_days + excluded.accepted_days,
    accepted_segments = accepted_segments + excluded.accepted_segments,
    duplicate_segments = duplicate_segments + excluded.duplicate_segments,
    rejected_rows = rejected_rows + excluded.rejected_rows,
    retry_rows = retry_rows + excluded.retry_rows
`);

type Outcome = 'accepted' | 'rejected' | 'retry';
function dayOutcome(day: unknown, firstDay: number, now: number): Outcome {
  if (typeof day !== 'number' || !Number.isSafeInteger(day) || day < firstDay) return 'rejected';
  return day <= Math.floor((now + LATE_UPLOAD_MS) / DAY_MS) ? 'accepted' : 'retry';
}

function parseSegment(raw: unknown, firstDay: number, now: number): Segment | Outcome {
  if (!raw || typeof raw !== 'object') return 'rejected';
  const item = raw as Partial<Segment>;
  const { sessionId, day, startedAt, endedAt, listeningMs, downloadedMs = 0, streamedMs = 0 } = item;
  if (typeof sessionId !== 'string' || !/^[a-z0-9-]{10,80}$/.test(sessionId) ||
      typeof day !== 'number' || typeof startedAt !== 'number' || typeof endedAt !== 'number' ||
      typeof listeningMs !== 'number' || !Number.isSafeInteger(startedAt) || !Number.isSafeInteger(endedAt) ||
      startedAt < day * DAY_MS || endedAt > (day + 1) * DAY_MS ||
      !Number.isSafeInteger(listeningMs) || listeningMs <= 0 || listeningMs > endedAt - startedAt ||
      !Number.isSafeInteger(downloadedMs) || !Number.isSafeInteger(streamedMs) ||
      downloadedMs < 0 || streamedMs < 0 || downloadedMs + streamedMs > listeningMs) return 'rejected';
  const outcome = dayOutcome(day, firstDay, now);
  if (outcome !== 'accepted') return outcome;
  if (endedAt > now + LATE_UPLOAD_MS) return 'retry';
  return { sessionId, day, startedAt, endedAt, listeningMs, downloadedMs, streamedMs };
}

const ingest = db.transaction((userId: string, firstDay: number, days: unknown[], segments: unknown[], receivedAt: number) => {
  let duplicates = 0;
  const dayResults = days.map((day): Outcome => {
    const result = dayOutcome(day, firstDay, receivedAt);
    if (result === 'accepted') addToDay.run(day, userId, 0);
    return result;
  });
  const segmentResults = segments.map((raw): Outcome => {
    const segment = parseSegment(raw, firstDay, receivedAt);
    if (typeof segment === 'string') return segment;
    const previous = getSegment.get(segment.day, userId, segment.sessionId);
    const downloaded = Math.max(previous?.downloaded_ms ?? 0, segment.downloadedMs);
    const streamed = Math.max(previous?.streamed_ms ?? 0, segment.streamedMs);
    if (previous && segment.listeningMs <= previous.listening_ms) {
      // A retransmission can supply source information missing from a legacy acknowledgement.
      if (downloaded + streamed > previous.listening_ms) return 'rejected';
      if (downloaded !== previous.downloaded_ms || streamed !== previous.streamed_ms) {
        updateSource.run(downloaded, streamed, receivedAt, segment.day, userId, segment.sessionId);
      } else {
        duplicates++;
      }
      return 'accepted';
    }
    if (!previous && countDaySegments.get(segment.day, userId)!.count >= MAX_SESSIONS_PER_DAY) return 'rejected';
    if (downloaded + streamed > segment.listeningMs) return 'rejected';
    const late = Number(receivedAt - segment.endedAt >= LATE_UPLOAD_MS);
    upsertSegment.run(segment.day, userId, segment.sessionId, segment.startedAt, segment.endedAt,
      segment.listeningMs, late, downloaded, streamed, receivedAt);
    addToDay.run(segment.day, userId, segment.listeningMs - (previous?.listening_ms ?? 0));
    return 'accepted';
  });
  const results = [...dayResults, ...segmentResults];
  const count = (rows: Outcome[], outcome: Outcome) => rows.filter(row => row === outcome).length;
  if (results.includes('accepted')) reportArrival.run(userId, receivedAt, receivedAt);
  addReceipt.run(Math.floor(receivedAt / DAY_MS), count(dayResults, 'accepted'),
    count(segmentResults, 'accepted') - duplicates, duplicates, count(results, 'rejected'), count(results, 'retry'));
  return { days: dayResults, segments: segmentResults };
});

const usersQuery = db.prepare<[{ today: number; week: number; month: number; year: number; now: number }], {
  total: number; verified: number; today: number; week: number; month: number; year: number;
}>(`
  SELECT COUNT(*) AS total, COUNT(CASE WHEN verified = 1 THEN 1 END) AS verified,
    COUNT(CASE WHEN created_at >= @today THEN 1 END) AS today,
    COUNT(CASE WHEN created_at >= @week THEN 1 END) AS week,
    COUNT(CASE WHEN created_at >= @month THEN 1 END) AS month,
    COUNT(CASE WHEN created_at >= @year THEN 1 END) AS year
  FROM users WHERE created_at <= @now
`);
const audienceQuery = db.prepare<[number, number, number, number], {
  daily: number; weekly: number; monthly: number;
}>(`
  SELECT COUNT(DISTINCT CASE WHEN day >= ? THEN user_id END) AS daily,
    COUNT(DISTINCT CASE WHEN day >= ? THEN user_id END) AS weekly,
    COUNT(DISTINCT user_id) AS monthly
  FROM analytics_days WHERE day BETWEEN ? AND ?
`);
const rangeAudience = db.prepare<[number, number], { active: number; listeners: number; listeningMs: number; userDays: number }>(`
  SELECT COUNT(DISTINCT user_id) AS active, COUNT(DISTINCT CASE WHEN listening_ms > 0 THEN user_id END) AS listeners,
    COALESCE(SUM(listening_ms), 0) AS listeningMs, COUNT(*) AS userDays
  FROM analytics_days WHERE day BETWEEN ? AND ?
`);
const dailySignups = db.prepare<[number, number], { day: number; signups: number; verifiedSignups: number }>(`
  SELECT CAST(created_at / 86400000 AS INTEGER) AS day, COUNT(*) AS signups,
    SUM(CASE WHEN verified = 1 THEN 1 ELSE 0 END) AS verifiedSignups
  FROM users WHERE created_at BETWEEN ? AND ? GROUP BY day
`);
const dailyActivity = db.prepare<[number, number], { day: number; active: number; listeners: number; listeningMs: number }>(`
  SELECT day, COUNT(*) AS active, COUNT(CASE WHEN listening_ms > 0 THEN 1 END) AS listeners,
    SUM(listening_ms) AS listeningMs FROM analytics_days WHERE day BETWEEN ? AND ? GROUP BY day
`);
const dailySegments = db.prepare<[number, number], { day: number; sessions: number; detailedMs: number; downloadedMs: number; streamedMs: number; lateSessions: number }>(`
  SELECT day, COUNT(*) AS sessions, SUM(listening_ms) AS detailedMs, SUM(downloaded_ms) AS downloadedMs,
    SUM(streamed_ms) AS streamedMs, SUM(late) AS lateSessions
  FROM analytics_segments WHERE day BETWEEN ? AND ? GROUP BY day
`);
const sessionsQuery = db.prepare<[number, number], {
  count: number; late: number; detailedMs: number; averageMs: number | null;
}>(`
  SELECT COUNT(*) AS count, COALESCE(SUM(late), 0) AS late, COALESCE(SUM(duration), 0) AS detailedMs,
    AVG(duration) AS averageMs FROM (
      SELECT SUM(listening_ms) AS duration, MAX(late) AS late
      FROM analytics_segments WHERE day BETWEEN ? AND ? GROUP BY user_id, session_id
    )
`);
const sessionRows = db.prepare<[number, number, number], {
  startedAt: number; endedAt: number; listeningMs: number; downloadedMs: number; streamedMs: number;
  late: number; lastReceivedAt: number | null;
}>(`
  SELECT MIN(started_at) AS startedAt, MAX(ended_at) AS endedAt, SUM(listening_ms) AS listeningMs,
    SUM(downloaded_ms) AS downloadedMs, SUM(streamed_ms) AS streamedMs, MAX(late) AS late,
    MAX(last_received_at) AS lastReceivedAt FROM analytics_segments
  WHERE day BETWEEN ? AND ? GROUP BY user_id, session_id ORDER BY endedAt DESC LIMIT ?
`);
const firstActivityDay = db.prepare<[], { day: number | null }>('SELECT MIN(day) AS day FROM analytics_days');
const reportersQuery = db.prepare<[], { accounts: number; firstReceivedAt: number | null; lastReceivedAt: number | null }>(`
  SELECT COUNT(*) AS accounts, MIN(first_received_at) AS firstReceivedAt, MAX(last_received_at) AS lastReceivedAt
  FROM analytics_reporters
`);
const firstReceiptDay = db.prepare<[], { day: number | null }>('SELECT MIN(day) AS day FROM analytics_receipts');
const receiptQuery = db.prepare<[number, number], {
  batches: number; acceptedDays: number; acceptedSegments: number; duplicateSegments: number; rejectedRows: number; retryRows: number;
}>(`
  SELECT COALESCE(SUM(batches), 0) AS batches, COALESCE(SUM(accepted_days), 0) AS acceptedDays,
    COALESCE(SUM(accepted_segments), 0) AS acceptedSegments, COALESCE(SUM(duplicate_segments), 0) AS duplicateSegments,
    COALESCE(SUM(rejected_rows), 0) AS rejectedRows, COALESCE(SUM(retry_rows), 0) AS retryRows
  FROM analytics_receipts WHERE day BETWEEN ? AND ?
`);
const retentionQuery = db.prepare<[number, number, number], { cohort: number; returned: number }>(`
  SELECT COUNT(*) AS cohort, COUNT(a.user_id) AS returned FROM users u
  LEFT JOIN analytics_days a ON a.user_id = u.id AND a.day = CAST(u.created_at / 86400000 AS INTEGER) + ?
  WHERE u.verified = 1 AND u.created_at >= ? AND u.created_at < ?
`);

function dateString(day: number): string { return new Date(day * DAY_MS).toISOString().slice(0, 10); }
function parseRange(req: Request, now: number) {
  const today = Math.floor(now / DAY_MS);
  const parseDay = (value: unknown) => {
    if (typeof value !== 'string' || !/^\d{4}-\d{2}-\d{2}$/.test(value)) return NaN;
    const day = Date.parse(value + 'T00:00:00Z') / DAY_MS;
    return Number.isInteger(day) && dateString(day) === value ? day : NaN;
  };
  const first = req.query.from === undefined ? today - 29 : parseDay(req.query.from);
  const last = req.query.to === undefined ? today : parseDay(req.query.to);
  if (!Number.isInteger(first) || !Number.isInteger(last) || first < 0 || last < first || last > today || last - first >= 366) return null;
  return { first, last };
}

function snapshot(socketMetrics: SocketMetrics, first: number, last: number, now = Date.now()) {
  const date = new Date(now);
  const today = Math.floor(now / DAY_MS);
  const dayStart = today * DAY_MS;
  const users = usersQuery.get({
    today: dayStart, week: dayStart - (date.getUTCDay() + 6) % 7 * DAY_MS,
    month: Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), 1), year: Date.UTC(date.getUTCFullYear(), 0, 1), now,
  })!;
  const active = audienceQuery.get(today, today - 6, today - 29, today)!;
  const audience = rangeAudience.get(first, last)!;
  const sessions = sessionsQuery.get(first, last)!;
  const activitySinceDay = firstActivityDay.get()!.day;
  const signups = new Map(dailySignups.all(first * DAY_MS, Math.min(now, (last + 1) * DAY_MS - 1)).map(row => [row.day, row]));
  const activity = new Map(dailyActivity.all(first, last).map(row => [row.day, row]));
  const details = new Map(dailySegments.all(first, last).map(row => [row.day, row]));
  const trend = Array.from({ length: last - first + 1 }, (_, index) => {
    const day = first + index;
    const registrations = signups.get(day);
    const usage = activity.get(day);
    const detail = details.get(day);
    const listeningMs = usage?.listeningMs ?? 0;
    const available = activitySinceDay !== null && day >= activitySinceDay;
    const detailedMs = detail?.detailedMs ?? 0;
    return {
      day, date: dateString(day), partial: day === today, activityAvailable: available,
      signups: registrations?.signups ?? 0, verifiedSignups: registrations?.verifiedSignups ?? 0,
      active: available ? usage?.active ?? 0 : null, listeners: available ? usage?.listeners ?? 0 : null,
      listeningMs: available ? listeningMs : null, downloadedMs: available ? detail?.downloadedMs ?? 0 : null,
      streamedMs: available ? detail?.streamedMs ?? 0 : null,
      unknownMs: available ? listeningMs - (detail?.downloadedMs ?? 0) - (detail?.streamedMs ?? 0) : null,
      sessionDays: available ? detail?.sessions ?? 0 : null,
      delayedSessionDays: available ? detail?.lateSessions ?? 0 : null,
      sessionDataComplete: available ? detailedMs === listeningMs : null,
    };
  });
  const available = trend.some(row => row.activityAvailable);
  const sum = (key: 'signups' | 'verifiedSignups' | 'downloadedMs' | 'streamedMs' | 'unknownMs') =>
    trend.reduce((total, row) => total + (row[key] ?? 0), 0);
  const sessionDataComplete = trend.every(row => row.sessionDataComplete !== false);
  const retention = [1, 7, 30].map(days => {
    const start = Math.max(first, activitySinceDay ?? today + 1);
    const end = Math.min(last, today - days - 1);
    const result = start <= end ? retentionQuery.get(days, start * DAY_MS, (end + 1) * DAY_MS)! : { cohort: 0, returned: 0 };
    return { days, ...result, from: start <= end ? dateString(start) : null, to: start <= end ? dateString(end) : null,
      rate: result.cohort ? result.returned / result.cohort : null };
  });
  return {
    generatedAt: now, activitySinceDay,
    range: { from: dateString(first), to: dateString(last), days: trend.length, includesToday: last === today, activityAvailable: available },
    users, active,
    selected: { ...audience, signups: sum('signups'), verifiedSignups: sum('verifiedSignups') },
    listening: {
      listeners: audience.listeners, listeningMs: audience.listeningMs,
      sessions: sessions.count, lateSessions: sessions.late,
      downloadedMs: sum('downloadedMs'), streamedMs: sum('streamedMs'), unknownMs: sum('unknownMs'),
      sessionDataComplete, missingSessionMs: Math.max(0, audience.listeningMs - sessions.detailedMs),
      averagePerListenerMs: audience.listeners ? Math.round(audience.listeningMs / audience.listeners) : null,
      averageSessionMs: sessionDataComplete && sessions.averageMs !== null ? Math.round(sessions.averageMs) : null,
    },
    retention, quality: { receiptSinceDay: firstReceiptDay.get()!.day, ...reportersQuery.get()!, ...receiptQuery.get(first, last)! },
    live: { ...socketMetrics, uptimeSeconds: Math.floor(process.uptime()) }, trend,
    recentSessions: sessionRows.all(first, last, 10).map(({ late, ...session }) => ({ ...session, late: late === 1 })),
  };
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
  res.status(403).json({ error: 'HTTPS required.' });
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
    const { version, days, segments } = req.body ?? {};
    if (!Array.isArray(days) || days.length > BATCH_LIMIT || !Array.isArray(segments) || segments.length > BATCH_LIMIT ||
        (version !== undefined && version !== 2)) {
      res.status(400).json({ error: 'Invalid activity batch.' }); return;
    }
    const firstDay = Math.floor(user.created_at / DAY_MS);
    if (version !== 2 && (days.some(day => dayOutcome(day, firstDay, now) !== 'accepted') ||
        segments.some(segment => typeof parseSegment(segment, firstDay, now) === 'string'))) {
      res.status(400).json({ error: 'Invalid activity batch.' }); return;
    }
    const result = ingest(user.id, firstDay, days, segments, now);
    cachedSnapshot = undefined;
    if (version === 2) { res.json(result); return; }
    if ([...result.days, ...result.segments].some(outcome => outcome !== 'accepted')) {
      res.status(400).json({ error: 'Some activity rows could not be accepted.' }); return;
    }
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
    if (!user || !isAdminUser(user)) {
      res.status(401).json({ error: 'Check your admin credentials and authenticator code.' });
      return;
    }
    if (!enforceLimit(res, ADMIN_MFA_LIMIT.check(user.id))) return;
    if (!verifyAdminMfa(user, code)) {
      res.status(401).json({ error: 'Check your admin credentials and authenticator code.' });
      return;
    }
    ADMIN_MFA_LIMIT.reset(user.id);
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

  const requireAdmin: RequestHandler = (req, res, next) => {
    const token = readAdminCookie(req);
    const userId = token ? verifyAdminToken(token) : null;
    const user = userId ? getUserById(userId) : undefined;
    if (!user || !isAdminUser(user)) {
      res.status(401).json({ error: 'Sign in with an approved admin account.' });
      return;
    }
    const limiter = req.path === '/export' ? ADMIN_EXPORT_LIMIT : ADMIN_READ_LIMIT;
    if (!enforceLimit(res, limiter.check(user.id))) return;
    next();
  };

  router.get('/dashboard', requireAdmin, (req, res) => {
    const now = Date.now();
    const range = parseRange(req, now);
    if (!range) { res.status(400).json({ error: 'Choose a UTC date range of up to 366 days ending today or earlier.' }); return; }
    if (!cachedSnapshot || now - cachedSnapshot.generatedAt > 5000 ||
        cachedSnapshot.range.from !== dateString(range.first) || cachedSnapshot.range.to !== dateString(range.last)) {
      cachedSnapshot = snapshot(liveMetrics(), range.first, range.last, now);
    }
    res.json({ ...cachedSnapshot, live: { ...liveMetrics(), uptimeSeconds: Math.floor(process.uptime()) } });
  });

  router.get('/export', requireAdmin, (req, res) => {
    const exportedAt = Date.now();
    const range = parseRange(req, exportedAt);
    if (!range) { res.status(400).json({ error: 'Invalid date range.' }); return; }
    const rows = sessionRows.all(range.first, range.last, 50_001);
    if (rows.length > 50_000) { res.status(400).json({ error: 'Choose a shorter range for session export (maximum 50,000 rows).' }); return; }
    const iso = (value: number | null) => value === null ? '' : new Date(value).toISOString();
    const csv = [
      'started_at_utc,ended_at_utc,listening_ms,downloaded_ms,streamed_ms,unknown_ms,delayed_upload,last_detail_update_received_at_utc,range_from_utc,range_to_utc,exported_at_utc',
      ...rows.map(row => [iso(row.startedAt), iso(row.endedAt), row.listeningMs, row.downloadedMs, row.streamedMs,
        row.listeningMs - row.downloadedMs - row.streamedMs, row.late, iso(row.lastReceivedAt),
        dateString(range.first), dateString(range.last), iso(exportedAt)].join(',')),
    ].join('\r\n');
    res.type('text/csv').attachment(`nuclear-sessions-${dateString(range.first)}-${dateString(range.last)}.csv`).send(csv);
  });

  return router;
}
