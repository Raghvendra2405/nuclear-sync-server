# nuclear-sync-server

Two things live here now:

1. **Auth** — every feature in the mobile app requires a verified account
   (username + email + password, OTP email verification on signup). This
   server owns that: a SQLite user table, `/auth/register` →
   `/auth/verify-otp` → session token, `/auth/login`, `/auth/me`.
2. **Listening party sync** — a WebSocket relay so a group of friends can
   share one queue and playback position. It does **not** touch audio or
   YouTube: each phone still resolves and plays its own stream locally (same
   as solo playback). This only relays small JSON state messages, so it
   stays extremely light — no IP-rotation, no YouTube-facing traffic,
   nothing that scales with listener count the way the old backend's
   extraction service did. WebSocket connections require a valid session
   token (`?token=` query param) — a room's member list shows real account
   usernames, not client-supplied names, so nobody can spoof another
   member's identity.

## Local dev

1. Copy `.env` (SMTP creds, JWT secrets — see below) into this folder. It's
   gitignored; never commit it.
2. `npm install`
3. `npm run dev` — starts on `http(s)://localhost:8787`; the WebSocket
   listens on the same port/server.

`node smoketest.mjs` runs a two-client round-trip test (login, room
creation/join, queue add, play) against a running dev server and prints what
each client sees. It needs a verified test account to exist already — create
one via `curl -X POST .../auth/register` first (see inline comments in the
script for the exact flow, including how to grab the OTP without reading a
real inbox: temporarily add a `console.log` in `sendOtpEmail`, as instructed
inline there).

### Required `.env` keys

```
PORT=8787
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=<gmail address>
SMTP_PASS=<gmail app password, not your real password>
OTP_VALIDATION_TOKEN_SECRET=<random hex — signs the short-lived OTP-verification token>
OTP_VALIDATION_TOKEN_EXPIRE_IN=10m
AUTH_TOKEN_SECRET=<a different random hex — signs the long-lived login session token>
AUTH_TOKEN_EXPIRE_IN=30d
```

Generate a secret with `node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"`.

**If you're using a Gmail account for SMTP:** use an [app password](https://myaccount.google.com/apppasswords),
not the account's real password. If a real password or app password for this
account ever ends up pasted somewhere outside this gitignored `.env` file
(chat, a committed file, etc.), rotate it — app passwords are free and
instant to regenerate.

## Protocol

See `src/protocol.ts` — single source of truth for the sync message shapes.
The mobile app keeps its own hand-copied version
(`src/sync/protocol.ts` in `nuclear-mobile`) since they're separate npm
packages; update both sides together when this changes. Auth has no shared
protocol file — it's a plain REST API (`src/auth.ts`), the mobile side just
calls the documented endpoints.

Rooms are in-memory only (no database) — a server restart drops all active
listening parties. An empty room is kept for 30 seconds (brief reconnect
tolerance) before being discarded. Users, by contrast, persist in
`users.db` (SQLite, gitignored, created on first run) — back this up if you
care about not losing accounts on a redeploy.

## Deploying to EC2

Plain Node.js process, not a container — same spirit as the old
`nuclear-backend` deploy but simpler: no Docker, no Caddy, no yt-dlp,
no cookies/PO-token setup.

1. **Launch/reuse an EC2 instance.** A `t2.micro`/`t3.micro` free-tier
   instance is overkill for this — it's relaying small JSON messages and
   running a handful of bcrypt hashes per login, not serving media.
2. **Install Node.js 20+** on the instance.
3. **Copy this folder to the instance** (`scp -r nuclear-sync-server
   ec2-user@<ip>:~/`, or `git clone` if pushed to a repo — `.env` and
   `*.db` are gitignored, so copy `.env` over separately, e.g. `scp .env
   ec2-user@<ip>:~/nuclear-sync-server/`).
4. **Build and run:**
   ```
   cd nuclear-sync-server
   npm install --omit=dev
   npm run build
   node dist/server.js
   ```
5. **Keep it running** across reboots/crashes — a minimal systemd unit:
   ```ini
   [Unit]
   Description=nuclear-sync-server
   After=network.target

   [Service]
   WorkingDirectory=/home/ec2-user/nuclear-sync-server
   ExecStart=/usr/bin/node dist/server.js
   EnvironmentFile=/home/ec2-user/nuclear-sync-server/.env
   Restart=always
   User=ec2-user

   [Install]
   WantedBy=multi-user.target
   ```
   Save as `/etc/systemd/system/nuclear-sync.service`, then
   `sudo systemctl enable --now nuclear-sync`.
6. **Open the port** in the instance's security group: inbound TCP 8787 (or
   whatever `PORT` you set) from `0.0.0.0/0`. No IP rotation needed — unlike
   the YouTube-extraction backend, this server isn't the thing YouTube could
   rate-limit, so a single stable IP is fine indefinitely.
7. **Strongly consider TLS (`wss://`/`https://`) before relying on this for
   real accounts** — right now it's plain `ws://`/`http://`, which means
   passwords and session tokens cross the network unencrypted. Fine for
   local dev; a real risk once this handles real users' passwords over the
   public internet. A domain + Let's Encrypt cert behind a reverse proxy
   (Caddy, same pattern as the old backend's deploy) is the standard fix —
   worth doing before telling friends to actually create accounts on this.
8. **Point the mobile app at it:** set `EXPO_PUBLIC_SYNC_SERVER_URL` to
   `ws://<instance-ip>:8787` (or `wss://your-domain` once TLS is set up).
   Also remove the mobile app's `network_security_config.xml` cleartext
   allowance for `localhost`/`10.0.2.2` once pointed at a real `wss://`
   server — it exists only to unblock local dev testing against plain
   `ws://localhost`, and should shrink back to nothing (HTTPS-only) once
   there's a real TLS endpoint to point at instead.
