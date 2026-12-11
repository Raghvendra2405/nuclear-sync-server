import 'dotenv/config';

import { createServer } from 'node:http';
import { fileURLToPath, URL } from 'node:url';

import express from 'express';
import { WebSocketServer, type WebSocket } from 'ws';

import { analyticsTransport, createAnalyticsRouter } from './analytics.js';
import { authRouter, onSessionRevoked, requireAuth, verifySessionToken } from './auth.js';
import { getUserById } from './db.js';
import type { ClientMessage, RoomMode, ServerMessage, TrackMeta } from './protocol.js';
import { createRoom, getRoom, joinRoom, leaveRoom, type Room } from './rooms.js';

const PORT = Number(process.env.PORT ?? 8787);
const HOST = process.env.HOST ?? '0.0.0.0';

const app = express();
app.set('trust proxy', 'loopback');
app.use(express.json());
app.use('/admin', analyticsTransport, (_req, res, next) => {
  res.set({
    'Content-Security-Policy': "default-src 'self'; frame-ancestors 'none'; base-uri 'none'; object-src 'none'; form-action 'self'",
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
  });
  next();
}, express.static(fileURLToPath(new URL('../admin/', import.meta.url))));
app.use('/auth', authRouter);
app.get('/auth/me', requireAuth, (req, res) => {
  const user = getUserById((req as express.Request & { userId: string }).userId);
  if (!user) {
    res.status(404).json({ error: 'User not found' });
    return;
  }
  res.json({ user: { id: user.id, username: user.username, email: user.email } });
});

const httpServer = createServer(app);
const wss = new WebSocketServer({ server: httpServer });

type ConnState = {
  room: Room | null;
  memberId: string | null;
  userId: string;
  username: string;
  tokenExpiresAt: number;
};
const connStates = new WeakMap<WebSocket, ConnState>();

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
  if (ws.readyState === ws.OPEN) {ws.send(JSON.stringify(message));}
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === 'object' && value !== null;
}

function isTrackMeta(value: unknown): value is TrackMeta {
  if (!isRecord(value)) {return false;}
  return (
    typeof value.id === 'string' &&
    typeof value.title === 'string' &&
    typeof value.artist === 'string' &&
    (value.durationMs === undefined || Number.isFinite(value.durationMs)) &&
    (value.artwork === undefined || typeof value.artwork === 'string')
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
    case 'play':
    case 'pause':
      return { type: raw.type };
    case 'join-room':
      return typeof raw.code === 'string' ? { type: 'join-room', code: raw.code } : null;
    case 'add-to-queue':
      return isTrackMeta(raw.track) ? { type: 'add-to-queue', track: raw.track } : null;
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
function pushState(room: Room): void {
  const state = room.state();
  for (const conn of room.connections) {
    const connState = connStates.get(conn.ws);
    if (!connState) {continue;}
    send(conn.ws, {
      type: 'room-state',
      room: state,
      selfId: conn.memberId,
      isHost: connState.userId === room.hostUserId,
    });
  }
}

wss.on('connection', (ws, req) => {
  // Attached before anything else — including the auth check below — so a
  // rejected (unauthenticated) connection is still covered. Without a
  // listener, an 'error' event (e.g. ECONNRESET while the socket is closing)
  // has no handler and crashes the process — EventEmitter rethrows unhandled
  // 'error' events synchronously.
  ws.on('error', (err) => {
    console.error('WebSocket error', err);
  });

  let session: ReturnType<typeof verifySessionToken>;
  try {
    const token = new URL(req.url ?? '', 'http://localhost').searchParams.get('token');
    session = token ? verifySessionToken(token) : null;
  } catch (err) {
    // A malformed request URL (bad percent-encoding, stray characters, etc.)
    // throws synchronously here — before any 'message' is ever parsed, and
    // outside any 'error' event on the socket. Left unguarded, this would
    // crash the process the same way an unhandled dispatch exception would.
    console.error('Error parsing WebSocket connection URL', err);
    ws.close(1008, 'Bad request');
    return;
  }
  if (!session) {
    ws.close(4001, 'Not authenticated');
    return;
  }
  const user = getUserById(session.userId);
  if (!user) {
    ws.close(4001, 'Not authenticated');
    return;
  }

  connStates.set(ws, {
    room: null,
    memberId: null,
    userId: session.userId,
    username: user.username,
    tokenExpiresAt: session.expiresAt,
  });

  ws.on('message', (raw) => {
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

    const state = connStates.get(ws)!;

    try {
      dispatch(msg, ws, state);
    } catch (err) {
      console.error('Error handling WebSocket message', err);
      send(ws, { type: 'error', message: 'Internal error' });
    }
  });

  ws.on('close', () => {
    const state = connStates.get(ws);
    if (state?.room) {
      leaveRoom(state.room, ws);
      pushState(state.room);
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
        leaveCurrentRoom(state, ws);
        const room = createRoom();
        const memberId = joinRoom(room, ws, state.username);
        room.hostUserId = state.userId;
        state.room = room;
        state.memberId = memberId;
        pushState(room);
        return;
      }

      case 'join-room': {
        const room = getRoom(msg.code);
        if (!room) {
          send(ws, { type: 'error', message: `Room "${msg.code}" not found` });
          return;
        }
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
        pushState(state.room);
        return;
      }

      case 'leave-room': {
        leaveCurrentRoom(state, ws);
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
        switch (msg.type) {
          case 'add-to-queue':
            room.addToQueue(msg.track, state.memberId);
            break;
          case 'remove-from-queue':
            room.removeFromQueue(msg.index);
            break;
          case 'reorder-queue':
            room.reorderQueue(msg.from, msg.to);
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
        pushState(room);
        return;
      }
    }
}

onSessionRevoked((userId) => {
  for (const ws of wss.clients) {
    const state = connStates.get(ws);
    if (state?.userId === userId) {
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
const TOKEN_EXPIRY_CHECK_INTERVAL_MS = 60_000;
setInterval(() => {
  const now = Date.now();
  for (const ws of wss.clients) {
    const state = connStates.get(ws);
    if (state && state.tokenExpiresAt <= now) {
      ws.close(4001, 'Session expired — log in again');
    }
  }
}, TOKEN_EXPIRY_CHECK_INTERVAL_MS).unref();

httpServer.listen(PORT, HOST, () => {
  console.log(`nuclear-sync-server listening on http://${HOST}:${PORT} (ws shares the same port)`);
});
