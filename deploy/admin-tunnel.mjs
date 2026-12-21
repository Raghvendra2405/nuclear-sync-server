import { createServer, request } from 'node:http';

// Start after SSH forwards the EC2 loopback port to this computer.
const tunnelPort = Number(process.argv[2] ?? 18787);
const browserPort = Number(process.argv[3] ?? 18788);
if (![tunnelPort, browserPort].every((port) => Number.isInteger(port) && port > 0 && port <= 65535) || tunnelPort === browserPort) {
  throw new Error('Choose two distinct local ports.');
}

const hosts = new Set([`localhost:${browserPort}`, `127.0.0.1:${browserPort}`]);
const posts = new Set(['/analytics/login', '/analytics/logout', '/auth/forgot-password', '/auth/reset-password', '/auth/resend-otp']);

const server = createServer((req, res) => {
  const host = req.headers.host;
  if (!hosts.has(host) || (req.headers.origin && req.headers.origin !== `http://${host}`)) {
    res.writeHead(403).end('Local admin access only.');
    return;
  }

  const path = req.url?.split('?')[0];
  const reading = req.method === 'GET' || req.method === 'HEAD';
  const allowed = (reading && (path === '/admin' || path?.startsWith('/admin/') || path === '/analytics/dashboard' || path === '/analytics/export')) ||
    (req.method === 'POST' && posts.has(path));
  if (!allowed) {
    res.writeHead(404).end('Not found.');
    return;
  }

  const headers = { ...req.headers, 'x-forwarded-proto': 'https', 'x-forwarded-for': '127.0.0.1' };
  delete headers.connection;
  delete headers['proxy-connection'];
  delete headers.forwarded;
  const upstream = request({ hostname: '127.0.0.1', port: tunnelPort, path: req.url, method: req.method, headers }, (response) => {
    const responseHeaders = { ...response.headers };
    delete responseHeaders.connection;
    res.writeHead(response.statusCode ?? 502, responseHeaders);
    response.pipe(res);
  });
  upstream.setTimeout(15_000, () => upstream.destroy());
  upstream.on('error', () => {
    if (!res.headersSent) res.writeHead(502).end('Keep your SSH tunnel running and try again.');
    else res.destroy();
  });
  req.on('aborted', () => upstream.destroy());
  req.pipe(upstream);
});

server.listen(browserPort, '127.0.0.1', () => {
  console.log(`Admin dashboard: http://localhost:${browserPort}/admin/`);
});
