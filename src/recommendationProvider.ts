import { trustedArtworkUrl } from './artwork.js';

const MAX_RESPONSE_BYTES = 256 * 1024;

export type Recommendation = { title: string; artist: string; artwork?: string };

export async function fetchRecommendations(
  apiKey: string,
  artist: string,
  title: string,
  limit: number,
  request: typeof fetch = fetch,
): Promise<Recommendation[]> {
  const url = new URL('https://ws.audioscrobbler.com/2.0/');
  url.search = new URLSearchParams({
    method: 'track.getsimilar', artist, track: title, limit: String(limit),
    api_key: apiKey, format: 'json', autocorrect: '1',
  }).toString();
  const response = await request(url, { signal: AbortSignal.timeout(10_000), redirect: 'error' });
  if (!response.ok || !response.body) throw new Error('Recommendations unavailable');
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let size = 0;
  try {
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      size += value.byteLength;
      if (size > MAX_RESPONSE_BYTES) throw new Error('Recommendation response too large');
      chunks.push(value);
    }
  } finally {
    await reader.cancel().catch(() => {});
    reader.releaseLock();
  }
  const data = JSON.parse(Buffer.concat(chunks).toString('utf8')) as {
    error?: number;
    similartracks?: { track?: unknown };
  };
  if (data.error === 6) return [];
  if (data.error || !Array.isArray(data.similartracks?.track)) throw new Error('Recommendations unavailable');
  const tracks: Recommendation[] = [];
  for (const raw of data.similartracks.track.slice(0, limit)) {
    if (!raw || typeof raw !== 'object') continue;
    const item = raw as { name?: unknown; artist?: { name?: unknown }; image?: unknown };
    const title = typeof item.name === 'string' ? item.name.trim() : '';
    const artist = typeof item.artist?.name === 'string' ? item.artist.name.trim() : '';
    if (!title || !artist || title.length > 256 || artist.length > 256) continue;
    const images = Array.isArray(item.image) ? item.image : [];
    const artwork = trustedArtworkUrl(images.at(-1)?.['#text']);
    tracks.push({ title, artist, artwork });
  }
  return tracks;
}
