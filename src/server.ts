import 'dotenv/config';

import { createServer } from 'node:http';
import { URL } from 'node:url';

import express from 'express';
import { WebSocketServer, type WebSocket } from 'ws';

import { authRouter, requireAuth, verifySessionToken } from './auth.js';
import { getUserById } from './db.js';
import type { ClientMessage, ServerMessage } from './protocol.js';
import { createRoom, getRoom, joinRoom, leaveRoom, type Room } from './rooms.js';

const PORT = Number(process.env.PORT ?? 8787);

const app = express();
app.use(express.json());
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

type ConnState = { room: Room | null; memberId: string | null; userId: string };
const connStates = new WeakMap<WebSocket, ConnState>();

function send(ws: WebSocket, message: ServerMessage): void {
  if (ws.readyState === ws.OPEN) {ws.send(JSON.stringify(message));}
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
  const token = new URL(req.url ?? '', 'http://localhost').searchParams.get('token');
  const userId = token ? verifySessionToken(token) : null;
  if (!userId) {
    ws.close(4001, 'Not authenticated');
    return;
  }
  const user = getUserById(userId);
  if (!user) {
    ws.close(4001, 'Not authenticated');
    return;
  }

  connStates.set(ws, { room: null, memberId: null, userId });

  ws.on('message', (raw) => {
    let msg: ClientMessage;
    try {
      msg = JSON.parse(raw.toString());
    } catch {
      send(ws, { type: 'error', message: 'Malformed message' });
      return;
    }

    const state = connStates.get(ws)!;

    switch (msg.type) {
      case 'ping': {
        send(ws, { type: 'pong', clientTime: msg.clientTime, serverTime: Date.now() });
        return;
      }

      case 'create-room': {
        const room = createRoom();
        const memberId = joinRoom(room, ws, user.username);
        room.hostUserId = userId;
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
        const memberId = joinRoom(room, ws, user.username);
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
        if (state.room) {
          leaveRoom(state.room, ws);
          pushState(state.room);
          state.room = null;
          state.memberId = null;
        }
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
  });

  ws.on('close', () => {
    const state = connStates.get(ws);
    if (state?.room) {
      leaveRoom(state.room, ws);
      pushState(state.room);
    }
  });
});

httpServer.listen(PORT, () => {
  console.log(`nuclear-sync-server listening on http(s)://0.0.0.0:${PORT} (ws shares the same port)`);
});
