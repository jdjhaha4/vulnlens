// 앱 화면 파일은 항상 서버에 새 버전이 있는지 확인하고(no-cache), 오프라인일 때만 캐시를 씁니다.
// 취약점 데이터(다른 도메인)는 건드리지 않습니다.
const V = 'vulnlens-2026.12.15-3';
self.addEventListener('install', e => { self.skipWaiting(); });
self.addEventListener('activate', e => { e.waitUntil(caches.keys().then(ks => Promise.all(ks.filter(k => k !== V).map(k => caches.delete(k)))).then(() => self.clients.claim())); });
self.addEventListener('fetch', e => {
  const u = new URL(e.request.url);
  if (e.request.method !== 'GET' || u.origin !== location.origin) return;
  e.respondWith(fetch(e.request.url, { cache: 'no-cache' })
    .then(r => { if (r.ok) { const c = r.clone(); caches.open(V).then(x => x.put(e.request, c)); } return r; })
    .catch(() => caches.match(e.request, { ignoreSearch: true }).then(r => r || caches.match('./', { ignoreSearch: true }))));
});
