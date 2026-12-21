import 'dotenv/config';

import { createServer, type IncomingMessage } from 'node:http';
import { monitorEventLoopDelay } from 'node:perf_hooks';
import { isIP } from 'node:net';
import { fileURLToPath, URL } from 'node:url';

import express from 'express';
import { WebSocketServer, type WebSocket } from 'ws';

import { analyticsTransport, createAnalyticsRouter } from './analytics.js';
import { trustedArtworkUrl } from './artwork.js';
import { authRouter, consumeSocketTicket, onSessionRevoked, requireAuth, verifySessionToken } from './auth.js';
import { cleanExpiredData, db, getSession, getUserById } from './db.js';
import { AuthenticationBusyError } from './passwords.js';
import { createRateLimiter } from './rateLimit.js';
import { recommendationsRouter } from './recommendations.js';
import type { ClientMessage, QueueChange, RoomMode, ServerMessage, TrackMeta } from './protocol.js';
import { createRoom, flushRooms, getRoom, joinRoom, leaveRoom, markRoomDirty, MAX_ROOM_MEMBERS, type Room } from './rooms.js';

const PORT = Number(process.env.PORT ?? 8787);
const REQUIRE_TLS = process.env.REQUIRE_TLS === 'true' || process.env.NODE_ENV === 'production';
const HOST = process.env.HOST ?? (REQUIRE_TLS ? '127.0.0.1' : '0.0.0.0');
const MAX_CONNECTIONS = 1500;
const MAX_CONNECTIONS_PER_USER = 6;
const MAX_CONNECTIONS_PER_IP = 30;
const MAX_BUFFERED_BYTES = 4 * 1024 * 1024;
const ALLOW_LEGACY_WS_TOKEN = process.env.NODE_ENV === 'production'
  ? process.env.ALLOW_LEGACY_WS_TOKEN === 'true'
  : process.env.ALLOW_LEGACY_WS_TOKEN !== 'false';
const upgradeLimiter = createRateLimiter(60_000, 40, 10_000);
const userMessages = createRateLimiter(10_000, 100, 10_000);
const roomJoinLimiter = createRateLimiter(60_000, 20, 10_000);
const roomCreateLimiter = createRateLimiter(60_000, 6, 10_000);
const eventLoop = monitorEventLoopDelay({ resolution: 20 });
eventLoop.enable();
let shuttingDown = false;

const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 'loopback');
app.use((_req, res, next) => {
  res.set({ 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'X-Frame-Options': 'DENY' });
  next();
});
app.get('/health', (_req, res) => {res.sendStatus(shuttingDown ? 503 : 200);});
app.get('/ready', (_req, res) => {
  try { db.prepare('SELECT 1').get(); res.sendStatus(shuttingDown ? 503 : 200); }
  catch { res.sendStatus(503); }
});
app.use((req, res, next) => {
  if (REQUIRE_TLS && !req.secure) {res.status(403).json({ error: 'HTTPS required.' }); return;}
  if (req.secure) {res.set('Strict-Transport-Security', 'max-age=31536000');}
  next();
});
app.use(express.json({ limit: '64kb' }));
app.use('/admin', analyticsTransport, (_req, res, next) => {
  res.set({
    'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'",
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
  });
  next();
}, express.static(fileURLToPath(new URL('../admin/', import.meta.url))));
app.use('/auth', authRouter);
app.use('/recommendations', analyticsTransport, recommendationsRouter);
app.get('/auth/me', requireAuth, (req, res) => {
  const user = getUserById((req as express.Request & { userId: string }).userId);
  if (!user) {
    res.status(404).json({ error: 'User not found' });
    return;
  }
  res.json({ user: { id: user.id, username: user.username, email: user.email } });
});

const httpServer = createServer({ headersTimeout: 10_000, requestTimeout: 15_000, keepAliveTimeout: 5000, maxHeaderSize: 8192 }, app);
httpServer.maxConnections = MAX_CONNECTIONS + 500;
const wss = new WebSocketServer({ noServer: true, maxPayload: 16 * 1024, perMessageDeflate: false });

type ConnState = {
  room: Room | null;
  memberId: string | null;
  userId: string;
  username: string;
  tokenExpiresAt: number;
  sessionId?: string;
  ip: string;
  alive: boolean;
  incremental: boolean;
};
const connStates = new WeakMap<WebSocket, ConnState>();
const userConnections = new Map<string, number>();
const ipConnections = new Map<string, number>();

function isLoopback(address: string): boolean {
  return address === '127.0.0.1' || address === '::1' || address === '::ffff:127.0.0.1';
}

function socketIp(req: IncomingMessage): string {
  const remote = req.socket.remoteAddress ?? 'unknown';
  const forwarded = req.headers['x-forwarded-for'];
  const client = typeof forwarded === 'string' ? forwarded.split(',').at(-1)?.trim() : undefined;
  return isLoopback(remote) && client && isIP(client) ? client : remote;
}

httpServer.on('upgrade', (req, socket, head) => {
  const reject = (status: string) => { socket.end(`HTTP/1.1 ${status}\r\nConnection: close\r\nContent-Length: 0\r\n\r\n`); };
  socket.on('error', () => socket.destroy());
  if (shuttingDown || wss.clients.size >= MAX_CONNECTIONS) {reject('503 Service Unavailable'); return;}
  const ip = socketIp(req);
  if (!upgradeLimiter.check(ip).allowed || (ipConnections.get(ip) ?? 0) >= MAX_CONNECTIONS_PER_IP) {reject('429 Too Many Requests'); return;}
  if (REQUIRE_TLS && (!isLoopback(req.socket.remoteAddress ?? '') || req.headers['x-forwarded-proto'] !== 'https')) {reject('403 Forbidden'); return;}
  try {
    const url = new URL(req.url ?? '', 'http://localhost');
    if (url.pathname !== '/') {reject('404 Not Found'); return;}
    const auth = req.headers.authorization;
    const ticket = url.searchParams.get('ticket');
    const token = auth?.startsWith('Bearer ') ? auth.slice(7) : ALLOW_LEGACY_WS_TOKEN ? url.searchParams.get('token') : null;
    const session = ticket ? consumeSocketTicket(ticket) : token ? verifySessionToken(token) : null;
    const user = session && getUserById(session.userId);
    if (!session || !user?.verified) {reject('401 Unauthorized'); return;}
    if ((userConnections.get(user.id) ?? 0) >= MAX_CONNECTIONS_PER_USER) {reject('429 Too Many Requests'); return;}
    wss.handleUpgrade(req, socket, head, (ws) => {
      connStates.set(ws, { room: null, memberId: null, userId: user.id, username: user.username,
        tokenExpiresAt: session.expiresAt, sessionId: session.sessionId, ip, alive: true,
        incremental: url.searchParams.get('protocol') === '2' });
      userConnections.set(user.id, (userConnections.get(user.id) ?? 0) + 1);
      ipConnections.set(ip, (ipConnections.get(ip) ?? 0) + 1);
      wss.emit('connection', ws, req);
    });
  } catch {reject('503 Service Unavailable');}
});

app.use('/analytics', createAnalyticsRouter(() => {
  const rooms = new Set<Room>();
  const users = new Set<string>();
  let connections = 0;
  for (const socket of wss.clients) {
    const state = connStates.get(socket);
    if (!state || socket.readyState !== socket.OPEN) {continue;}
    connections++;
    users.add(state.userId);
    if (state.room) {rooms.add(state.room);}
  }
  return { connections, connectedUsers: users.size, activeRooms: rooms.size };
}));

function send(ws: WebSocket, message: ServerMessage): void {
  sendEncoded(ws, JSON.stringify(message));
}

function sendEncoded(ws: WebSocket, message: string): void {
  if (ws.readyState !== ws.OPEN) {return;}
  if (ws.bufferedAmount + Buffer.byteLength(message) > MAX_BUFFERED_BYTES) {ws.terminate(); return;}
  ws.send(message);
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function isTrackMeta(value: unknown): value is TrackMeta {
  if (!isRecord(value)) {return false;}
  return (
    typeof value.id === 'string' && value.id.length > 0 && Buffer.byteLength(value.id) <= 512 &&
    typeof value.title === 'string' && value.title.length > 0 && value.title.length <= 256 && Buffer.byteLength(value.title) <= 512 &&
    typeof value.artist === 'string' && value.artist.length <= 256 && Buffer.byteLength(value.artist) <= 512 &&
    (value.durationMs === undefined || (typeof value.durationMs === 'number' && Number.isFinite(value.durationMs) && value.durationMs >= 0 && value.durationMs <= 86_400_000)) &&
    (value.artwork === undefined || (typeof value.artwork === 'string' && Buffer.byteLength(value.artwork) <= 2048))
  );
}

// The decoded JSON from a WebSocket message is attacker-controlled and was
// previously trusted as ClientMessage via a type cast alone — a wrong-typed
// field (e.g. `code` as a number) would reach rooms.ts and throw
// synchronously inside the 'message' event, which — with no try/catch
// around dispatch and no 'error' listener on the socket — could crash the
// whole process. This validates shape before anything downstream sees it.
function parseClientMessage(raw: unknown): ClientMessage | null {
  if (!isRecord(raw) || typeof raw.type !== 'string') {return null;}
  switch (raw.type) {
    case 'create-room':
    case 'leave-room':
    case 'sync-room':
    case 'play':
    case 'pause':
      return { type: raw.type };
    case 'join-room':
      return typeof raw.code === 'string' && /^[A-Z2-9]{5}$/i.test(raw.code) ? { type: 'join-room', code: raw.code } : null;
    case 'add-to-queue':
      return isTrackMeta(raw.track) ? { type: 'add-to-queue', track: {
        id: raw.track.id, title: raw.track.title, artist: raw.track.artist,
        durationMs: raw.track.durationMs || undefined,
        artwork: trustedArtworkUrl(raw.track.artwork),
      } } : null;
    case 'remove-from-queue':
      return Number.isInteger(raw.index) ? { type: 'remove-from-queue', index: raw.index as number } : null;
    case 'reorder-queue':
      return Number.isInteger(raw.from) && Number.isInteger(raw.to)
        ? { type: 'reorder-queue', from: raw.from as number, to: raw.to as number }
        : null;
    case 'seek':
      return Number.isFinite(raw.positionMs) ? { type: 'seek', positionMs: raw.positionMs as number } : null;
    case 'skip-to':
      return Number.isInteger(raw.index) ? { type: 'skip-to', index: raw.index as number } : null;
    case 'set-mode':
      return raw.mode === 'all' || raw.mode === 'host-only'
        ? { type: 'set-mode', mode: raw.mode as RoomMode }
        : null;
    case 'ping':
      return Number.isFinite(raw.clientTime) ? { type: 'ping', clientTime: raw.clientTime as number } : null;
    default:
      return null;
  }
}

// Sent per-connection (not a single broadcast payload) because selfId and
// isHost are different for every member in the room.
function pushState(room: Room, incremental = false, queueChange?: QueueChange): void {
  room.revision++;
  markRoomDirty(room);
  const update = incremental ? JSON.stringify({ type: 'room-update', update: {
    code: room.code, revision: room.revision, currentIndex: room.currentIndex, isPlaying: room.isPlaying,
    positionMs: room.positionMs, positionAtMs: room.positionAtMs, mode: room.mode, queueChange,
  } }) : undefined;
  let state: string | undefined;
  for (const conn of room.connections) {
    const connState = connStates.get(conn.ws);
    if (!connState) {continue;}
    if (update && connState.incremental) {sendEncoded(conn.ws, update); continue;}
    state ??= JSON.stringify(room.state());
    sendEncoded(conn.ws, `{"type":"room-state","room":${state},"selfId":${JSON.stringify(conn.memberId)},"isHost":${connState.userId === room.hostUserId}}`);
  }
}

function sendRoomSnapshot(ws: WebSocket, state: ConnState): void {
  if (!state.room || !state.memberId) {return;}
  send(ws, { type: 'room-state', room: state.room.state(), selfId: state.memberId, isHost: state.userId === state.room.hostUserId });
}

wss.on('connection', (ws) => {
  // Attached before anything else — including the auth check below — so a
  // rejected (unauthenticated) connection is still covered. Without a
  // listener, an 'error' event (e.g. ECONNRESET while the socket is closing)
  // has no handler and crashes the process — EventEmitter rethrows unhandled
  // 'error' events synchronously.
  ws.on('error', (err) => {
    console.error('WebSocket error', err);
  });

  const state = connStates.get(ws)!;
  ws.on('pong', () => {state.alive = true;});
  ws.on('message', (raw, isBinary) => {
    if (state.tokenExpiresAt <= Date.now()) {ws.close(4001, 'Session expired'); return;}
    if (isBinary || !userMessages.check(state.userId).allowed) {
      ws.close(1008, 'Message limit exceeded');
      return;
    }
    let parsed: unknown;
    try {
      parsed = JSON.parse(raw.toString());
    } catch {
      send(ws, { type: 'error', message: 'Malformed message' });
      return;
    }

    const msg = parseClientMessage(parsed);
    if (!msg) {
      send(ws, { type: 'error', message: 'Malformed message' });
      return;
    }

    try {
      dispatch(msg, ws, state);
    } catch (err) {
      console.error('Error handling WebSocket message', err);
      send(ws, { type: 'error', message: 'Internal error' });
    }
  });

  ws.on('close', () => {
    leaveCurrentRoom(state, ws);
    for (const [map, key] of [[userConnections, state.userId], [ipConnections, state.ip]] as const) {
      const count = (map.get(key) ?? 1) - 1;
      if (count <= 0) {map.delete(key);} else {map.set(key, count);}
    }
  });
});

// Leaves whatever room this connection currently holds membership in (if
// any) before it joins a different one. create-room/join-room used to
// overwrite state.room with the new room without this, so a client that
// switched rooms (or rejoined the same room without an explicit
// 'leave-room') kept a stale Connection/Member entry in the old room
// forever — rejoining the same room doubled up as two members on one
// socket, and switching rooms left a phantom member behind in the old one.
function leaveCurrentRoom(state: ConnState, ws: WebSocket): void {
  if (!state.room) {return;}
  const previousRoom = state.room;
  leaveRoom(previousRoom, ws);
  pushState(previousRoom);
  state.room = null;
  state.memberId = null;
}

function dispatch(msg: ClientMessage, ws: WebSocket, state: ConnState): void {
    switch (msg.type) {
      case 'ping': {
        send(ws, { type: 'pong', clientTime: msg.clientTime, serverTime: Date.now() });
        return;
      }

      case 'create-room': {
        if (!roomCreateLimiter.check(state.userId).allowed) {send(ws, { type: 'error', message: 'Too many room creations' }); return;}
        const room = createRoom();
        if (!room) {send(ws, { type: 'error', message: 'Room capacity reached' }); return;}
        leaveCurrentRoom(state, ws);
        const memberId = joinRoom(room, ws, state.username);
        room.hostUserId = state.userId;
        state.room = room;
        state.memberId = memberId;
        pushState(room);
        return;
      }

      case 'join-room': {
        if (!roomJoinLimiter.check(state.userId).allowed) {send(ws, { type: 'error', message: 'Too many join attempts' }); return;}
        const room = getRoom(msg.code);
        if (!room) {
          send(ws, { type: 'error', message: `Room "${msg.code}" not found` });
          return;
        }
        if (state.room === room) {sendRoomSnapshot(ws, state); return;}
        if (room.connections.size >= MAX_ROOM_MEMBERS) {send(ws, { type: 'error', message: 'Room is full' }); return;}
        leaveCurrentRoom(state, ws);
        const memberId = joinRoom(room, ws, state.username);
        state.room = room;
        state.memberId = memberId;
        pushState(room);
        return;
      }

      case 'set-mode': {
        if (!state.room || !state.memberId) {
          send(ws, { type: 'error', message: 'Join a room first' });
          return;
        }
        if (state.userId !== state.room.hostUserId) {
          send(ws, { type: 'error', message: 'Only the host can change playback mode' });
          return;
        }
        state.room.setMode(msg.mode);
        pushState(state.room, true);
        return;
      }

      case 'leave-room': {
        leaveCurrentRoom(state, ws);
        return;
      }

      case 'sync-room': {
        sendRoomSnapshot(ws, state);
        return;
      }

      case 'add-to-queue':
      case 'remove-from-queue':
      case 'reorder-queue':
      case 'play':
      case 'pause':
      case 'seek':
      case 'skip-to': {
        if (!state.room || !state.memberId) {
          send(ws, { type: 'error', message: 'Join a room first' });
          return;
        }
        const room = state.room;
        let queueChange: QueueChange | undefined;
        switch (msg.type) {
          case 'add-to-queue':
            if (!room.addToQueue(msg.track, state.memberId)) {send(ws, { type: 'error', message: 'Queue capacity reached' }); return;}
            queueChange = { type: 'add', item: room.queue[room.queue.length - 1] };
            break;
          case 'remove-from-queue':
            if (msg.index < 0 || msg.index >= room.queue.length) {return;}
            room.removeFromQueue(msg.index);
            queueChange = { type: 'remove', index: msg.index };
            break;
          case 'reorder-queue':
            if (msg.from < 0 || msg.from >= room.queue.length || msg.to < 0 || msg.to >= room.queue.length || msg.from === msg.to) {return;}
            room.reorderQueue(msg.from, msg.to);
            queueChange = { type: 'move', from: msg.from, to: msg.to };
            break;
          case 'play':
            room.play();
            break;
          case 'pause':
            room.pause();
            break;
          case 'seek':
            room.seek(msg.positionMs);
            break;
          case 'skip-to':
            room.skipTo(msg.index);
            break;
        }
        pushState(room, true, queueChange);
        return;
      }
    }
}

onSessionRevoked((userId, sessionId) => {
  for (const ws of wss.clients) {
    const state = connStates.get(ws);
    if (state?.userId === userId && (!sessionId || state.sessionId === sessionId)) {
      ws.close(4001, 'Password changed — log in again');
    }
  }
});

// A WebSocket's token is only ever checked once, at connect time — nothing
// revisits it afterward, so a connection opened with a token that later
// expires (naturally, by its own `exp`, independent of any password reset)
// just stays authenticated forever instead of actually expiring. Sweeping
// periodically and closing anything past its token's expiry keeps a long-
// lived socket honoring the same lifetime an HTTP request re-checks on
// every call.
const TOKEN_EXPIRY_CHECK_INTERVAL_MS = 30_000;
setInterval(() => {
  const now = Date.now();
  for (const ws of wss.clients) {
    const state = connStates.get(ws);
    if (!state) {continue;}
    if (!state.alive) {ws.terminate(); continue;}
    let expired = state.tokenExpiresAt <= now;
    try {
      if (state.sessionId) {
        const session = getSession(state.sessionId);
        expired ||= !session || session.expires_at <= now;
      }
    } catch {
      ws.close(1013, 'Session verification temporarily unavailable');
      continue;
    }
    if (expired) {
      ws.close(4001, 'Session expired');
      continue;
    }
    state.alive = false;
    if (ws.readyState === ws.OPEN) {ws.ping();}
  }
}, TOKEN_EXPIRY_CHECK_INTERVAL_MS).unref();

cleanExpiredData();
setInterval(() => {
  try { cleanExpiredData(); } catch { console.error('Could not clean expired data'); }
}, 60 * 60_000).unref();
setInterval(() => {
  console.log(JSON.stringify({ event: 'runtime', rssBytes: process.memoryUsage().rss,
    eventLoopP95Ms: Math.round(eventLoop.percentile(95) / 1e6), connections: wss.clients.size }));
  eventLoop.reset();
}, 60_000).unref();

app.use((error: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
  if (error instanceof AuthenticationBusyError) {res.set('Retry-After', '5').status(503).json({ error: 'Server busy. Try again shortly.' }); return;}
  const status = error && typeof error === 'object' && 'status' in error ? error.status : undefined;
  if (status === 400 || status === 413) {res.status(status).json({ error: 'Invalid or oversized request.' }); return;}
  console.error('Unhandled request error');
  res.status(500).json({ error: 'Internal server error.' });
});

function shutdown(): void {
  if (shuttingDown) {return;}
  shuttingDown = true;
  flushRooms();
  let httpClosed = false;
  let socketsClosed = false;
  const finish = () => {
    if (!httpClosed || !socketsClosed) {return;}
    flushRooms();
    eventLoop.disable();
    db.close();
    process.exit(0);
  };
  for (const ws of wss.clients) {ws.close(1012, 'Server restarting');}
  wss.close(() => {socketsClosed = true; finish();});
  httpServer.close(() => {httpClosed = true; finish();});
  setTimeout(() => {
    for (const ws of wss.clients) {ws.terminate();}
    httpServer.closeAllConnections();
  }, 5000).unref();
}
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);

httpServer.listen(PORT, HOST, () => {
  const address = httpServer.address();
  const boundPort = typeof address === 'object' && address ? address.port : PORT;
  console.log(`nuclear-sync-server listening on http://${HOST}:${boundPort} (ws shares the same port)`);
});
