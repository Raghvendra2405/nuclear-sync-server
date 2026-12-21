import { customAlphabet } from 'nanoid';
import type { WebSocket } from 'ws';

import type { Member, QueueItem, RoomMode, RoomState, TrackMeta } from './protocol.js';
import { db } from './db.js';
import { trustedArtworkUrl } from './artwork.js';

// Unambiguous charset (no 0/O/1/I) — these codes get read aloud/typed by hand.
const roomCode = customAlphabet('ABCDEFGHJKLMNPQRSTUVWXYZ23456789', 5);
const memberId = customAlphabet('abcdefghijklmnopqrstuvwxyz0123456789', 12);

// How long an empty room is kept around before cleanup, in case everyone's
// phone briefly dropped connection (screen lock, tunnel blip) and is about to
// reconnect — not worth losing the whole session's queue over that.
const EMPTY_ROOM_GRACE_MS = 30_000;
const RECOVERY_GRACE_MS = 120_000;
export const MAX_ROOMS = 2000;
export const MAX_ROOM_MEMBERS = 40;
export const MAX_QUEUE_ITEMS = 200;
const MAX_TOTAL_QUEUE_ITEMS = 15_000;
let queuedTracks = 0;

type Connection = { ws: WebSocket; memberId: string };

class Room {
  code: string;
  revision = 0;
  queue: QueueItem[] = [];
  currentIndex = 0;
  isPlaying = false;
  positionMs = 0;
  positionAtMs = Date.now();
  members = new Map<string, Member>(); // memberId -> Member
  connections = new Set<Connection>();
  emptySince: number | null = null;
  // The authenticated account (not memberId — that's regenerated on every
  // reconnect) that created the room. Never sent to clients directly; each
  // connection is told only whether *it* is the host (see isHost in
  // server.ts's pushState).
  hostUserId: string | null = null;
  mode: RoomMode = 'all';

  constructor(code: string) {
    this.code = code;
  }

  state(): RoomState {
    return {
      code: this.code,
      revision: this.revision,
      members: [...this.members.values()],
      queue: this.queue,
      currentIndex: this.currentIndex,
      isPlaying: this.isPlaying,
      positionMs: this.positionMs,
      positionAtMs: this.positionAtMs,
      mode: this.mode,
    };
  }

  setMode(mode: RoomMode): void {
    this.mode = mode;
  }

  // Call before any playback-state mutation so positionMs reflects "now" if
  // playing (extrapolated from the last known position) before being changed
  // again — otherwise a play->pause in quick succession would lose the
  // elapsed time in between.
  private settlePosition(): void {
    if (this.isPlaying) {
      this.positionMs += Date.now() - this.positionAtMs;
      this.positionMs = Math.max(0, Math.min(this.positionMs, this.queue[this.currentIndex]?.track.durationMs ?? 86_400_000));
    }
    this.positionAtMs = Date.now();
  }

  play(): void {
    // Nothing to play with an empty queue — without this guard, isPlaying
    // could end up true with no current track (e.g. right after the last
    // queued track was removed, or before anything was ever added).
    if (this.queue.length === 0) {return;}
    this.settlePosition();
    this.isPlaying = true;
  }

  pause(): void {
    this.settlePosition();
    this.isPlaying = false;
  }

  seek(positionMs: number): void {
    // Nothing to seek within on an empty queue — without this guard, a seek
    // here sets a stale positionMs that then gets inherited by whatever
    // track is added next (currentIndex is already 0, so the new track
    // lands exactly on it), reporting playback partway into a track that
    // was never actually playing.
    if (this.queue.length === 0) {return;}
    this.settlePosition();
    const duration = this.queue[this.currentIndex]?.track.durationMs;
    this.positionMs = Math.min(Math.max(0, positionMs), duration ?? 24 * 60 * 60_000);
  }

  skipTo(index: number): void {
    if (index < 0 || index >= this.queue.length) {return;}
    this.settlePosition();
    this.currentIndex = index;
    this.positionMs = 0;
  }

  addToQueue(track: TrackMeta, addedBy: string): boolean {
    if (this.queue.length >= MAX_QUEUE_ITEMS || queuedTracks >= MAX_TOTAL_QUEUE_ITEMS) {return false;}
    // Belt-and-suspenders alongside the seek() guard above: adding the
    // first track to an empty queue should always start it fresh at 0,
    // regardless of what stale positionMs might otherwise be sitting
    // around from before the queue was last emptied.
    if (this.queue.length === 0) {
      this.positionMs = 0;
      this.positionAtMs = Date.now();
    }
    this.queue.push({ track, addedBy });
    queuedTracks++;
    return true;
  }

  removeFromQueue(index: number): void {
    if (index < 0 || index >= this.queue.length) {return;}
    this.queue.splice(index, 1);
    queuedTracks--;
    if (index < this.currentIndex) {
      this.currentIndex--;
    } else if (index === this.currentIndex) {
      this.settlePosition();
      this.positionMs = 0;
    }
    // currentIndex pointed at a now-removed slot (e.g. the last item in the
    // queue) and needs clamping back into range — otherwise it's left
    // pointing past the end of the array. An empty queue has nothing to
    // play, so stop playback entirely rather than leaving isPlaying true
    // with no current track.
    if (this.queue.length === 0) {
      this.currentIndex = 0;
      this.isPlaying = false;
    } else if (this.currentIndex >= this.queue.length) {
      this.currentIndex = this.queue.length - 1;
    }
  }

  reorderQueue(from: number, to: number): void {
    if (from < 0 || from >= this.queue.length || to < 0 || to >= this.queue.length) {return;}
    const [item] = this.queue.splice(from, 1);
    this.queue.splice(to, 0, item);
    // Keep currentIndex pointing at the same actual item it pointed at before.
    if (from === this.currentIndex) {this.currentIndex = to;}
    else if (from < this.currentIndex && to >= this.currentIndex) {this.currentIndex--;}
    else if (from > this.currentIndex && to <= this.currentIndex) {this.currentIndex++;}
  }
}

const rooms = new Map<string, Room>();
const cleanupTimers = new Map<string, ReturnType<typeof setTimeout>>();
const dirtyRooms = new Set<Room>();

db.exec(`CREATE TABLE IF NOT EXISTS sync_rooms (
  code TEXT PRIMARY KEY,
  host_user_id TEXT,
  state_json TEXT NOT NULL,
  refreshed_at INTEGER NOT NULL
)`);
const saveRoom = db.prepare(`INSERT INTO sync_rooms(code, host_user_id, state_json, refreshed_at) VALUES (?, ?, ?, ?)
  ON CONFLICT(code) DO UPDATE SET host_user_id = excluded.host_user_id, state_json = excluded.state_json,
    refreshed_at = excluded.refreshed_at`);
const removeRoom = db.prepare('DELETE FROM sync_rooms WHERE code = ?');
const deleteExpiredRooms = db.prepare('DELETE FROM sync_rooms WHERE refreshed_at < ?');
const readPersistedRooms = db.prepare<[], { code: string; host_user_id: string | null; state_json: string }>('SELECT code, host_user_id, state_json FROM sync_rooms');

export function markRoomDirty(room: Room): void { dirtyRooms.add(room); }
const flushRoomRows = db.transaction((now: number, pending: Room[]) => {
  for (const room of pending) {
    const { members: _members, ...state } = room.state();
    saveRoom.run(room.code, room.hostUserId, JSON.stringify(state), now);
  }
  deleteExpiredRooms.run(now - RECOVERY_GRACE_MS);
});

export function flushRooms(): void {
  if (!dirtyRooms.size) {return;}
  const pending = [...dirtyRooms];
  try { flushRoomRows(Date.now(), pending); dirtyRooms.clear(); }
  catch { console.error('Could not persist listening party state'); }
}

deleteExpiredRooms.run(Date.now() - RECOVERY_GRACE_MS);
for (const stored of readPersistedRooms.all()) {
  try {
    const state = JSON.parse(stored.state_json) as RoomState;
    if (!Array.isArray(state.queue) || state.queue.length > MAX_QUEUE_ITEMS || queuedTracks + state.queue.length > MAX_TOTAL_QUEUE_ITEMS) {removeRoom.run(stored.code); continue;}
    const room = new Room(stored.code);
    room.hostUserId = stored.host_user_id;
    room.queue = state.queue.map(item => ({
      ...item, track: { ...item.track, artwork: trustedArtworkUrl(item.track.artwork) },
    }));
    room.currentIndex = state.currentIndex;
    room.isPlaying = state.isPlaying;
    room.positionMs = state.positionMs;
    room.positionAtMs = state.positionAtMs;
    room.mode = state.mode;
    room.revision = state.revision ?? 0;
    rooms.set(room.code, room);
    queuedTracks += room.queue.length;
    scheduleCleanupIfEmpty(room, RECOVERY_GRACE_MS);
  } catch {removeRoom.run(stored.code);}
}
setInterval(flushRooms, 1000).unref();
setInterval(() => {
  for (const room of rooms.values()) {if (room.connections.size > 0) {markRoomDirty(room);}}
}, 30_000).unref();

function scheduleCleanupIfEmpty(room: Room, graceMs = EMPTY_ROOM_GRACE_MS): void {
  if (room.connections.size > 0) {return;}
  const existing = cleanupTimers.get(room.code);
  if (existing) {clearTimeout(existing);}
  cleanupTimers.set(
    room.code,
    setTimeout(() => {
      if (room.connections.size === 0) {
        rooms.delete(room.code);
        queuedTracks -= room.queue.length;
        dirtyRooms.delete(room);
        removeRoom.run(room.code);
        cleanupTimers.delete(room.code);
      }
    }, graceMs).unref(),
  );
}

export function createRoom(): Room | null {
  if (rooms.size >= MAX_ROOMS) {return null;}
  let code = roomCode();
  while (rooms.has(code)) {code = roomCode();}
  const room = new Room(code);
  rooms.set(code, room);
  return room;
}

export function getRoom(code: string): Room | undefined {
  return rooms.get(code.toUpperCase());
}

export function newMemberId(): string {
  return memberId();
}

export function joinRoom(room: Room, ws: WebSocket, name: string): string {
  const id = newMemberId();
  room.members.set(id, { id, name: name.trim() || 'Guest' });
  room.connections.add({ ws, memberId: id });
  const pendingCleanup = cleanupTimers.get(room.code);
  if (pendingCleanup) {
    clearTimeout(pendingCleanup);
    cleanupTimers.delete(room.code);
  }
  return id;
}

export function leaveRoom(room: Room, ws: WebSocket): void {
  for (const conn of room.connections) {
    if (conn.ws === ws) {
      room.connections.delete(conn);
      room.members.delete(conn.memberId);
      break;
    }
  }
  scheduleCleanupIfEmpty(room);
}

export type { Room };
