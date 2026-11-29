/* Révisions S1 : fonctionnement hors connexion.
   Réseau d'abord (pour toujours avoir la dernière version), cache en secours. */
const C = 'rs1-cache-v1';
self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', e => e.waitUntil(self.clients.claim()));
const CDN = /(^|\.)fonts\.(googleapis|gstatic)\.com$|(^|\.)cdn\.jsdelivr\.net$/;
self.addEventListener('fetch', e => {
  const r = e.request;
  if (r.method !== 'GET') return;
  const u = new URL(r.url);
  const same = u.origin === self.location.origin;
  if (!same && !CDN.test(u.hostname)) return;
  // les fichiers chiffrés et keys.json sont rangés sans leur ?v= / ?t= pour rester utilisables hors connexion
  const plainKey = same && /\.(bin|json)$/.test(u.pathname) ? u.origin + u.pathname : null;
  e.respondWith((async () => {
    const c = await caches.open(C);
    try {
      const res = await fetch(r);
      if (res && (res.ok || res.type === 'opaque')) c.put(plainKey || r, res.clone()).catch(() => {});
      return res;
    } catch (err) {
      const hit = (plainKey && await c.match(plainKey)) || await c.match(r) || await c.match(r, { ignoreSearch: true });
      if (hit) return hit;
      if (r.mode === 'navigate') {
        const idx = await c.match(new URL('./', self.location).href) || await c.match(new URL('index.html', self.location).href);
        if (idx) return idx;
      }
      throw err;
    }
  })());
});
