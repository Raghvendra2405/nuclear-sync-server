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
creation/join, queue add, play) against a running dev server, checking that
each of the first client's actions actually reaches the second one, and
exits non-zero if any check fails. It needs a verified test account to
exist already — create one via `curl -X POST .../auth/register` first (see
inline comments in the script for the exact flow, including how to grab the
OTP without reading a real inbox: temporarily add a `console.log` in
`sendOtpEmail`, as instructed inline there). Run it with:

```
SMOKETEST_EMAIL=you@example.com SMOKETEST_PASSWORD=yourpassword node smoketest.mjs
```

The second client reuses the same account by default (the server allows
multiple sockets per user); set `SMOKETEST_EMAIL_2`/`SMOKETEST_PASSWORD_2`
to use a distinct one instead.

### Required `.env` keys

```
PORT=8787
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=<gmail address>
SMTP_PASS=<gmail app password, not your real password>
# false for port 587/25 (STARTTLS); true for port 465 (implicit TLS). Must
# match the port above — secure=true on 587 or secure=false on 465 will fail
# to connect.
SMTP_SECURE=false
# Optional: defaults to SMTP_USER if unset. Shown with a display name
# ("Nuclear" by default, override with MAIL_FROM_NAME) rather than a bare
# address — helps avoid the spam folder.
MAIL_FROM=<address OTP/reset emails are sent from>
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

## Optional music recommendations

Set `LASTFM_API_KEY` in the server-only environment file to enable similar-track
recommendations for updated mobile clients over HTTPS. The authenticated
`POST /recommendations` route sends only the requested artist, track and limit
to the provider, applies request and response bounds, and returns normalized
track metadata. The API key stays on the backend. An unset key yields an empty
recommendation list; catalog browsing and playback operate independently.
Use the provider's API under its applicable terms and retain attribution in
the recommendation view.

## Admin dashboard

The browser dashboard is served at `/admin/` on the same host as this server.
Set `ADMIN_EMAILS` to a comma-separated list of existing verified Nuclear
accounts, then restart the server. Sign in with one of those accounts.
An empty allowlist grants access to zero accounts.

Production admin sign-in requires an authenticator code. Configure a separate
Base32 TOTP secret for each administrator using `ADMIN_TOTP_SECRETS`, a JSON
object keyed by their normalized email address. For example, the value has the
shape `{"admin@example.com":"<base32 secret>"}`. Generate each secret using
20 cryptographically random bytes encoded as Base32 and enroll it in the
administrator's authenticator app with six digits, SHA-1 and a 30-second period.
Keep the actual secrets in the server environment file. `ADMIN_REQUIRE_MFA=true`
also enforces MFA outside production. The dashboard accepts each valid code
only once and revokes the admin session at logout.

For a local test, open `http://localhost:8787/admin/`. In production, set
`NODE_ENV=production` and `HOST=127.0.0.1` behind a TLS reverse proxy on the
same machine. The proxy must set `X-Forwarded-Proto: https` and the mobile app
must use the same service with a `wss://` URL in `EXPO_PUBLIC_SYNC_SERVER_URL`.
Deploy the updated mobile build to start collecting activity. Use `npm ci`
and `npm run build` for the server and include the `admin/` directory when
deploying the compiled server.

- Select up to 366 inclusive UTC dates. Current calendar signup counts and rolling DAU/WAU/MAU use the current UTC date. Registration counts reflect existing accounts, and verified signup counts reflect their current verification status.
- Active accounts are distinct signed-in accounts reporting an app foreground visit or listening. Listening time is measured from playback progress, split at UTC midnight and summed across devices. A session continues across tracks and starts again after five minutes without measured playback or an app reporter restart.
- Updated mobile builds collect locally in SQLite even when the configured transport is unavailable. Uploads require HTTPS (the mobile sync URL must use `wss://`), the original account, and connectivity. The v2 protocol acknowledges individual cumulative rows; duplicates and out-of-order retries do not increase totals. Permanently rejected rows stay in the local outbox, while future-dated rows can retry later. Upgrade the server before installing the updated mobile build.
- Local-file playback is recorded as downloaded-file listening; HTTP(S) playback is recorded as streaming. Older or unclassified reports are shown as unknown source. A delayed session has at least one update received five minutes or more after its reported end. Delay alone cannot establish whether playback happened offline.
- Daily history and cumulative session-day summaries are retained while the account exists. Previously pruned session detail and activity never collected by older app versions cannot be reconstructed. Dashboard coverage flags identify incomplete historical detail; today's results and previous dates can change as reports arrive.
- Registration-cohort retention reports exact-day returns on D1, D7 and D30 for currently verified accounts with mature return days in the observed activity history. Daily CSV contains exact integer milliseconds and coverage flags; session CSV contains range-limited timestamps and durations, with up to 50,000 rows per export. Reports include no played-track metadata, account identifiers or contact information.

## Deploying to EC2

Plain Node.js process, not a container — same spirit as the old
`nuclear-backend` deploy but simpler: no Docker, no Caddy, no yt-dlp,
no cookies/PO-token setup.

1. **Launch/reuse an EC2 instance.** A `t2.micro`/`t3.micro` free-tier
   instance is overkill for this — it's relaying small JSON messages and
   running a handful of bcrypt hashes per login, not serving media.
2. **Install Node.js 22+** on the instance — `better-sqlite3`'s locked
   version (see `package-lock.json`) requires it; Node 20 will fail to
   install or load the native module.
3. **Copy this folder to the instance** (`scp -r nuclear-sync-server
   ec2-user@<ip>:~/`, or `git clone` if pushed to a repo — `.env` and
   `*.db` are gitignored, so copy `.env` over separately, e.g. `scp .env
   ec2-user@<ip>:~/nuclear-sync-server/`).
4. **Build and run:**
   ```
   cd nuclear-sync-server
   npm ci
   npm run build
   npm prune --omit=dev
   node dist/server.js
   ```
   `npm run build` invokes `tsc`, which is a devDependency — installing
   with `--omit=dev` before building leaves it missing and the build fails.
   `npm ci` installs everything (needed to build), then `npm prune
   --omit=dev` drops the dev-only packages afterward so the deployed
   `node_modules` stays lean.
5. **Put a TLS reverse proxy in front before this is reachable from
   anywhere.** Without it, every password and session token this server
   issues crosses the network as plaintext `ws://`/`http://` — fine for
   `localhost`, not acceptable the moment a security group lets the public
   internet reach it. Set `HOST=127.0.0.1` in `.env` so the app only
   listens on loopback (never directly reachable), then use a free certificate
   for the public IP (see below) and an Nginx reverse proxy on port 443,
   forwarding to `127.0.0.1:8787` and
   setting `X-Forwarded-Proto: https`. Do this before step 7, not after.
6. **Keep it running** across reboots/crashes — a minimal systemd unit:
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
7. **Open only the proxy's port** in the instance's security group: inbound
   TCP 443 (and 80 too, if using Let's Encrypt's HTTP-01 challenge) from
   `0.0.0.0/0`. Do **not** open 8787 — with `HOST=127.0.0.1` from step 5 it
   isn't reachable externally anyway, and it should stay that way; every
   connection must go through the TLS proxy. No IP rotation needed beyond
   that — unlike the YouTube-extraction backend, this server isn't the
   thing YouTube could rate-limit, so a single stable IP is fine
   indefinitely.
8. **Point the mobile app at it:** set `EXPO_PUBLIC_SYNC_SERVER_URL` to
   `wss://your-domain` or the certified IP address described below. Also remove the
   mobile app's `network_security_config.xml` cleartext allowance for
   `localhost`/`10.0.2.2` once pointed at this real `wss://` server — it
   exists only to unblock local dev testing against plain `ws://localhost`,
   and should shrink back to nothing (HTTPS-only) now that there's a real
   TLS endpoint to point at instead.

### TLS with a public IP (no purchased domain)

Let's Encrypt issues [free short-lived IP certificates](https://letsencrypt.org/2026/03/11/shorter-certs-certbot).
Use Certbot 5.4+ with the existing stable public IP. Create `/var/www/acme`
and initially enable only the port 80 block from `nginx-ip.conf.example`.
Replace `YOUR_PUBLIC_IP` with the stable IP, reload Nginx, and request a certificate:

```sh
sudo certbot certonly --preferred-profile shortlived --webroot \
    --webroot-path /var/www/acme --ip-address YOUR_PUBLIC_IP \
    --deploy-hook 'systemctl reload nginx'
```

Use `--dry-run` for the first issuance test, then request a trusted certificate.
Enable the port 443 server block after the trusted certificate exists.
Configure the reverse proxy to serve the certificate on 443, forward HTTP and
WebSocket requests to 127.0.0.1:8787, and replace X-Forwarded-Proto and
X-Forwarded-For with the trusted proxy's values. Redact request query strings
from access logs. See `nginx-ip.conf.example` for a configuration template.
Keep automatic renewal active; these certificates expire after about six days.
Verify `https://YOUR_PUBLIC_IP/health` with ordinary certificate validation.

After the secure endpoint is working, use `HOST=127.0.0.1` and
`REQUIRE_TLS=true` on the server and `wss://YOUR_PUBLIC_IP` in the mobile app.
Production disables legacy query-string WebSocket access tokens by default.
During a legacy-client migration, `ALLOW_LEGACY_WS_TOKEN=true` explicitly
enables them. The current mobile app uses single-use connection tickets.
Direct access to port 8787 can
then be closed. `/ready` checks database availability.

For the mobile app, export `EXPO_PUBLIC_REQUIRE_TLS=true` in the build shell
together with `EXPO_PUBLIC_SYNC_SERVER_URL=wss://YOUR_PUBLIC_IP`. The new build
selects an HTTPS/WSS-only Android network configuration and removes iOS App
Transport Security exceptions. The existing IP-and-port build uses the legacy
configuration during the rollout.

### Session and protocol migration

The updated app requests session version 2 when logging in or completing an OTP
flow. These sessions use a 15-minute access token and a rotating refresh token
with a 30-day absolute lifetime. The server stores only hashes of refresh tokens.
Logout revokes the device session and closes its listening-party sockets.
The updated app's Signed-in devices setting lists its managed sessions and can
revoke other devices. Only sessions belonging to the authenticated account are
visible or revocable. Device labels contain the platform and sign-in time.
Existing accounts' bcrypt hashes migrate to Node's native asynchronous scrypt
on successful password authentication. The old application can continue using
its existing session format during the upgrade when `REQUIRE_SESSION_V2=false`
is explicitly configured. Production requires the modern session format by
default.

The new WebSocket protocol sends revisioned queue and playback updates. A
full snapshot remains available for reconnection and older clients. Recent
active rooms can be restored after a restart for up to two minutes. Limits on
connection, room, queue and message counts protect server resources.

### Backups

After building, run `npm run backup -- /secure/path/new-backup.db` to create
a consistent backup of the SQLite database. `DB_PATH` can override
the default `users.db`. Restrict access, encrypt backups before storing them
off-host, and periodically test a restore using a separate database location.
The backup command checks SQLite integrity before reporting success.

The `deploy/` directory contains systemd units for a dedicated service account
and a daily backup timer. Adapt the installation paths and environment file for
your instance. Move the existing database and its WAL safely before switching
`DB_PATH`; take an online backup first. The template keeps 14 days of local
backups. Store a separate encrypted copy off-host.

### Verification

`npm run test:security` builds the server and exercises session rotation,
revocation, WebSocket tickets, rate and payload limits, protocol compatibility
and listening-party restart recovery using a temporary database and loopback
server. The test never reads or modifies the existing `users.db`.
