// Artwork supplied by other room members must not turn their devices into
// clients of arbitrary hosts. These are the catalog image hosts used by the app.
const ARTWORK_HOSTS = [
  'mzstatic.com', 'dzcdn.net', 'ytimg.com', 'googleusercontent.com',
  'coverartarchive.org', 'archive.org', 'lastfm.freetls.fastly.net',
  'lastfm-img1.akamaized.net', 'lastfm-img2.akamaized.net',
  'lastfm-img3.akamaized.net', 'lastfm-img4.akamaized.net',
];

export function trustedArtworkUrl(value: unknown): string | undefined {
  if (typeof value !== 'string' || value.length > 2048 || /[\\\s]/.test(value)) return undefined;
  const host = /^https:\/\/([a-z0-9.-]+)(?:\/|$)/i.exec(value)?.[1].toLowerCase();
  if (!host || !ARTWORK_HOSTS.some(domain => host === domain || host.endsWith('.' + domain))) return undefined;
  return value;
}
