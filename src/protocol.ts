// Wire protocol between the mobile app and this server. Mirrored by hand in
// the mobile client (src/sync/protocol.ts in nuclear-mobile) since they're
// separate packages — keep both in sync when changing this file.
//
// This server relays small state messages only. It never touches audio: each
// phone still resolves and plays its own YouTube stream locally, exactly like
// solo playback — this just keeps "what song, what position, playing or
// paused" agreed across every device in the room.

export type TrackMeta = {
  id: string; // "provider:sourceId" — matches the mobile app's trackId()
  title: string;
  artist: string;
  durationMs?: number;
  artwork?: string;
};

export type QueueItem = {
  track: TrackMeta;
  addedBy: string; // member id
};

export type Member = {
  id: string;
  name: string;
};

export type RoomMode =
  // Every member's phone resolves and plays the current track — the
  // original/default behavior.
  | 'all'
  // Only the room's host actually plays audio (e.g. the host is connected to
  // a speaker at a party); everyone else can still add to and control the
  // queue, they just stay silent locally.
  | 'host-only';

export type RoomState = {
  code: string;
  revision?: number;
  members: Member[];
  queue: QueueItem[];
  currentIndex: number;
  isPlaying: boolean;
  // Playback position in ms, and the server timestamp (Date.now()) it was
  // accurate as of. Clients extrapolate forward using this pair plus their
  // own clock-offset correction (see ping/pong) rather than trusting a naive
  // "current position" value that's already stale by the time it arrives.
  positionMs: number;
  positionAtMs: number;
  mode: RoomMode;
};

// The connection itself carries identity (session token as a `?token=`
// query param on the WebSocket URL, verified once at connect time) — member
// name comes from the authenticated account, not a per-message field, so a
// client can't spoof another member's display name.
export type ClientMessage =
  | { type: 'create-room' }
  | { type: 'join-room'; code: string }
  | { type: 'leave-room' }
  | { type: 'sync-room' }
  | { type: 'add-to-queue'; track: TrackMeta }
  | { type: 'remove-from-queue'; index: number }
  | { type: 'reorder-queue'; from: number; to: number }
  | { type: 'play' }
  | { type: 'pause' }
  | { type: 'seek'; positionMs: number }
  | { type: 'skip-to'; index: number }
  // Host-only: changes whether every member's phone plays audio ('all') or
  // only the host's does ('host-only'). Rejected for non-host senders.
  | { type: 'set-mode'; mode: RoomMode }
  | { type: 'ping'; clientTime: number };

export type QueueChange =
  | { type: 'add'; item: QueueItem }
  | { type: 'remove'; index: number }
  | { type: 'move'; from: number; to: number };

export type RoomUpdate = Pick<RoomState, 'currentIndex' | 'isPlaying' | 'positionMs' | 'positionAtMs' | 'mode'> & {
  code: string;
  revision: number;
  queueChange?: QueueChange;
};

export type ServerMessage =
  // isHost is computed per-connection (the authenticated account that
  // created the room), so it's sent directly to each socket rather than via
  // a single broadcast payload — same reason selfId is per-connection.
  | { type: 'room-state'; room: RoomState; selfId: string; isHost: boolean }
  | { type: 'room-update'; update: RoomUpdate }
  | { type: 'error'; message: string }
  | { type: 'pong'; clientTime: number; serverTime: number };
