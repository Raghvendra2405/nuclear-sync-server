import { Router, type Request } from 'express';
import { requireAuth, type VerifiedSession } from './auth.js';
import { fetchRecommendations } from './recommendationProvider.js';
import { createRateLimiter, enforceLimit } from './rateLimit.js';

const accountLimit = createRateLimiter(60_000, 12, 10_000);
const providerLimit = createRateLimiter(60_000, 60, 1);
let activeRequests = 0;

export const recommendationsRouter = Router();
recommendationsRouter.post('/', requireAuth, async (req, res) => {
  const { userId } = (req as Request & { authSession: VerifiedSession }).authSession;
  const { artist, title, limit } = req.body ?? {};
  if (typeof artist !== 'string' || typeof title !== 'string' ||
      !artist.trim() || !title.trim() || artist.length > 256 || title.length > 256 ||
      !Number.isInteger(limit) || limit < 1 || limit > 50) {
    res.status(400).json({ error: 'Invalid recommendation request.' }); return;
  }
  if (!enforceLimit(res, accountLimit.check(userId))) return;
  const apiKey = process.env.LASTFM_API_KEY?.trim();
  if (!apiKey) { res.json({ tracks: [] }); return; }
  if (!enforceLimit(res, providerLimit.check('provider'))) return;
  if (activeRequests >= 4) { res.status(503).json({ error: 'Recommendations temporarily busy.' }); return; }
  activeRequests++;
  try {
    res.json({ tracks: await fetchRecommendations(apiKey, artist.trim(), title.trim(), limit) });
  } catch {
    // Upstream errors can include the full URL and API key. Keep them out of logs and responses.
    res.status(502).json({ error: 'Recommendations temporarily unavailable.' });
  } finally {
    activeRequests--;
  }
});
