import WebSocket from 'ws';

async function login(email, password) {
  const res = await fetch('http://localhost:8787/auth/login', {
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
    const ws = new WebSocket(`ws://localhost:8787?token=${token}`);
    let opened = false;
    ws.on('open', () => {
      opened = true;
      // The WS handshake completes before the server's auth check can reject
      // it — give it a moment to close the connection if the token is bad
      // before declaring the connection genuinely accepted.
      setTimeout(() => {
        if (ws.readyState === WebSocket.OPEN) {resolve(ws);}
      }, 300);
    });
    ws.on('close', (code, reason) => {
      if (!opened || code === 4001) {reject(new Error(`closed: ${code} ${reason}`));}
    });
  });
}

function once(ws) {
  return new Promise((resolve) => {
    ws.once('message', (raw) => resolve(JSON.parse(raw.toString())));
  });
}

// Reject an unauthenticated connection.
try {
  await connect('not-a-real-token');
  console.log('FAIL: unauthenticated connection was accepted');
} catch (err) {
  console.log('OK: unauthenticated connection rejected ->', err.message);
}

const token = await login('wesamarth1313@gmail.com', 'testpass123');
console.log('OK: logged in, token acquired');

const a = await connect(token);
console.log('OK: authenticated connection accepted');

a.send(JSON.stringify({ type: 'create-room' }));
const created = await once(a);
console.log('A created room:', created.room.code, 'selfId:', created.selfId, 'member name:', created.room.members[0].name);

a.send(JSON.stringify({
  type: 'add-to-queue',
  track: { id: 'youtube:abc123', title: 'Test Song', artist: 'Test Artist' },
}));
const afterAdd = await once(a);
console.log('Queue after add:', afterAdd.room.queue);

a.send(JSON.stringify({ type: 'play' }));
const afterPlay = await once(a);
console.log('isPlaying after play:', afterPlay.room.isPlaying);

a.close();
process.exit(0);
