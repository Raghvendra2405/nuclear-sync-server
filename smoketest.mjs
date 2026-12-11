import WebSocket from 'ws';

// Credentials come from the environment rather than being embedded here —
// a real account's email/password shouldn't live in a file that gets
// committed. Create a verified test account first (see README.md), then:
//   SMOKETEST_EMAIL=you@example.com SMOKETEST_PASSWORD=... node smoketest.mjs
// The second client defaults to the same account (the server allows
// multiple sockets per user) so the two-client sync check below works with
// just one test account; point SMOKETEST_EMAIL_2/PASSWORD_2 at a distinct
// account to use two instead.
const EMAIL = process.env.SMOKETEST_EMAIL;
const PASSWORD = process.env.SMOKETEST_PASSWORD;
const EMAIL_2 = process.env.SMOKETEST_EMAIL_2 ?? EMAIL;
const PASSWORD_2 = process.env.SMOKETEST_PASSWORD_2 ?? PASSWORD;
const BASE_URL = process.env.SMOKETEST_URL ?? 'http://localhost:8787';
const WS_URL = BASE_URL.replace(/^http/, 'ws');

if (!EMAIL || !PASSWORD) {
  console.error('Set SMOKETEST_EMAIL and SMOKETEST_PASSWORD to a verified test account before running.');
  process.exit(1);
}

// Unlike plain console.log("FAIL: ...") lines, which only ever *read* as a
// problem, this actually fails the run: a wrong result sets a non-zero
// exit code, so a broken check can't hide in a wall of "OK" output.
let failures = 0;
function check(condition, okMessage, failMessage) {
  if (condition) {
    console.log('OK:', okMessage);
  } else {
    failures++;
    console.error('FAIL:', failMessage);
  }
}

async function login(email, password) {
  const res = await fetch(`${BASE_URL}/auth/login`, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({ email, password }),
  });
  const body = await res.json();
  if (!res.ok) {throw new Error(`login failed: ${JSON.stringify(body)}`);}
  return body.token;
}

function connect(token) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(`${WS_URL}?token=${token}`);
    let settled = false;
    const settle = (fn, value) => {
      if (settled) {return;}
      settled = true;
      fn(value);
    };
    ws.on('open', () => {
      // The WS handshake completes before the server's auth check can reject
      // it — give it a moment to close the connection if the token is bad
      // before declaring the connection genuinely accepted.
      setTimeout(() => {
        if (ws.readyState === WebSocket.OPEN) {settle(resolve, ws);}
      }, 300);
    });
    // Any close before settling means the connection attempt failed —
    // previously this only rejected for "not yet opened" or code 4001
    // specifically, so a close with any other code (e.g. a server-side
    // parse error, or just a normal disconnect) after 'open' but before the
    // 300ms settle window left the promise pending forever.
    ws.on('close', (code, reason) => {
      settle(reject, new Error(`closed: ${code} ${reason}`));
    });
    ws.on('error', (err) => settle(reject, err));
  });
}

// Without a timeout or close/error handling, a server that silently stops
// sending room updates (crash, hung handler, dropped connection) would leave
// this Promise — and the whole smoke test process — hanging forever instead
// of failing.
function once(ws, timeoutMs = 5000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      cleanup();
      reject(new Error(`timed out waiting for a message after ${timeoutMs}ms`));
    }, timeoutMs);
    function onMessage(raw) {
      cleanup();
      resolve(JSON.parse(raw.toString()));
    }
    function onClose(code, reason) {
      cleanup();
      reject(new Error(`socket closed while waiting for a message: ${code} ${reason}`));
    }
    function onError(err) {
      cleanup();
      reject(err);
    }
    function cleanup() {
      clearTimeout(timer);
      ws.off('message', onMessage);
      ws.off('close', onClose);
      ws.off('error', onError);
    }
    ws.once('message', onMessage);
    ws.once('close', onClose);
    ws.once('error', onError);
  });
}

// Reject an unauthenticated connection.
try {
  await connect('not-a-real-token');
  check(false, '', 'unauthenticated connection was accepted');
} catch (err) {
  check(true, `unauthenticated connection rejected -> ${err.message}`, '');
}

const [tokenA, tokenB] = await Promise.all([login(EMAIL, PASSWORD), login(EMAIL_2, PASSWORD_2)]);
console.log('OK: logged in both clients');

const a = await connect(tokenA);
const b = await connect(tokenB);
console.log('OK: both authenticated connections accepted');

// The documented test is a two-client round-trip: everything from here on
// drives a second socket (b) alongside the first and checks that each of
// a's actions actually reaches it, not just that a's own view updates.
a.send(JSON.stringify({ type: 'create-room' }));
const created = await once(a);
check(created.type === 'room-state' && created.room.members.length === 1,
  `A created room ${created.room.code} with 1 member`,
  `unexpected state after create-room: ${JSON.stringify(created)}`);

b.send(JSON.stringify({ type: 'join-room', code: created.room.code }));
const [bJoined, aSeesJoin] = await Promise.all([once(b), once(a)]);
check(bJoined.room.members.length === 2 && aSeesJoin.room.members.length === 2,
  'B joined the room and A observed the second member',
  `membership mismatch after join: B saw ${bJoined.room.members.length}, A saw ${aSeesJoin.room.members.length}`);

a.send(JSON.stringify({
  type: 'add-to-queue',
  track: { id: 'youtube:abc123', title: 'Test Song', artist: 'Test Artist' },
}));
const [aAfterAdd, bAfterAdd] = await Promise.all([once(a), once(b)]);
check(aAfterAdd.room.queue.length === 1, 'A sees its own queued track', 'A did not see its own queued track');
check(bAfterAdd.room.queue.length === 1 && bAfterAdd.room.queue[0].track.id === 'youtube:abc123',
  'B observed the track A added to the queue',
  `B did not observe the queued track: ${JSON.stringify(bAfterAdd.room.queue)}`);

a.send(JSON.stringify({ type: 'play' }));
const [aAfterPlay, bAfterPlay] = await Promise.all([once(a), once(b)]);
check(aAfterPlay.room.isPlaying && bAfterPlay.room.isPlaying,
  'both clients observed isPlaying after A pressed play',
  `isPlaying did not propagate to both clients: A=${aAfterPlay.room.isPlaying} B=${bAfterPlay.room.isPlaying}`);

a.close();
b.close();

if (failures > 0) {
  console.error(`${failures} check(s) failed.`);
  process.exit(1);
}
console.log('All checks passed.');
process.exit(0);
