{
'use strict';
/* ---------- 기본 도구 ---------- */
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const enc = encodeURIComponent, dec = s => { try { return decodeURIComponent(s || ''); } catch { return s || ''; } };
const view = $('#view');
/* 안드로이드 앱에서만 있는 연결 고리 (native.js). 웹에서는 null */
const NAT = window.VLN || null;
/* 모바일 표(.stack): 각 칸에 열 이름 붙이기 */
const stackObs = new MutationObserver(() => {
  for (const c of document.querySelectorAll('.stack td:not([data-l])')) { let i = 0, p = c; while ((p = p.previousElementSibling)) i += p.colSpan; c.dataset.l = c.closest('table').rows[0].cells[i]?.textContent || ''; }
});
stackObs.observe(document.body, { childList: true, subtree: true });
const store = {
  get(k, d) { try { const v = localStorage.getItem('vl.' + k); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem('vl.' + k, JSON.stringify(v)); } catch {} try { NAT?.onStore?.(k, v); } catch {} },
  del(k) { try { localStorage.removeItem('vl.' + k); } catch {} }
};
const cfg = Object.assign({ nvdKey: '', tCrit: 0.5, tHigh: 0.1 }, store.get('cfg', {}));
const pct = x => x == null ? '-' : (x * 100).toFixed(x < 0.01 ? 2 : 1) + '%';
const PRI = [
  { k: '긴급', c: 'var(--p0)', act: '실제 공격 위험이 높습니다. 즉시 패치하세요.' },
  { k: '높음', c: 'var(--p1)', act: '이번 주 안에 조치하세요.' },
  { k: '보통', c: 'var(--p2)', act: '정기 패치 때 반영하세요.' },
  { k: '낮음', c: 'var(--p3)', act: '모니터링하세요.' }
];
const sevOf = s => s == null ? '' : s >= 9 ? 'CRITICAL' : s >= 7 ? 'HIGH' : s >= 4 ? 'MEDIUM' : s > 0 ? 'LOW' : 'NONE';
const SEV_KO = { CRITICAL: '치명', HIGH: '높음', MEDIUM: '중간', MODERATE: '중간', LOW: '낮음', NONE: '없음' };
let navId = 0;

/* ---------- 생태계 ---------- */
const ECOS = [
  ['auto', '자동 감지 (주요 패키지 생태계)'], ['npm', 'npm (JavaScript)'], ['PyPI', 'PyPI (Python)'],
  ['Maven', 'Maven (groupId:artifactId)'], ['Go', 'Go'], ['crates.io', 'crates.io (Rust)'], ['NuGet', 'NuGet (.NET)'],
  ['RubyGems', 'RubyGems'], ['Packagist', 'Packagist (PHP)'], ['Pub', 'Pub (Dart)'], ['Hex', 'Hex (Erlang/Elixir)'],
  ['Hackage', 'Hackage (Haskell)'], ['CRAN', 'CRAN (R)'], ['SwiftURL', 'Swift'], ['GitHub Actions', 'GitHub Actions'],
  ['Linux', 'Linux 커널'], ['Debian', 'Debian 패키지'], ['Ubuntu', 'Ubuntu 패키지'], ['Alpine', 'Alpine 패키지'],
  ['Red Hat', 'Red Hat 패키지'], ['Rocky Linux', 'Rocky Linux 패키지'], ['AlmaLinux', 'AlmaLinux 패키지'],
  ['nvd', 'NVD 제품 (SQLite·OpenSSL 등 C/C++·서버)']
];
$('#eco').innerHTML = ECOS.map(([v, l]) => `<option value="${esc(v)}">${esc(l)}</option>`).join('');
$('#eco').value = store.get('eco', 'auto');
const ecoLabel = e => (ECOS.find(x => x[0] === e) || [e, e])[1];
function autoEcos(n) {
  if (n.includes(':')) return ['Maven'];
  if (n.startsWith('@')) return ['npm'];
  if (/^[a-z0-9.-]+\.[a-z]{2,}\//i.test(n)) return ['Go'];
  if (n.includes('/')) return ['Packagist', 'Go', 'GitHub Actions'];
  return ['npm', 'PyPI', 'crates.io', 'NuGet', 'RubyGems', 'Pub', 'Hex'];
}

/* ---------- 네트워크 ---------- */
async function getJson(url, opt = {}, timeout = 25000) {
  const c = new AbortController(); const t = setTimeout(() => c.abort(), timeout);
  try {
    const r = await fetch(url, { ...opt, signal: c.signal });
    if (r.status === 404) return null;
    if (!r.ok) throw new Error(`${new URL(url).hostname} 응답 ${r.status}`);
    return await r.json();
  } catch (e) {
    if (e.name === 'AbortError') throw new Error(`${new URL(url).hostname} 시간 초과`);
    throw e;
  } finally { clearTimeout(t); }
}
const OSV = 'https://api.osv.dev/v1/';
const post = (u, b) => getJson(u, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify(b) });
async function osvQuery(body) {
  let out = [], token = '';
  for (let i = 0; i < 5; i++) {
    const d = await post(OSV + 'query', token ? { ...body, page_token: token } : body);
    out = out.concat(d?.vulns || []);
    token = d?.next_page_token; if (!token) break;
  }
  return out;
}
const osvVuln = id => getJson(OSV + 'vulns/' + enc(id));

async function pool(items, n, fn, onEach) {
  let i = 0, done = 0;
  const run = async () => { while (i < items.length) { const k = i++; try { await fn(items[k]); } catch {} done++; onEach && onEach(done, items.length); } };
  await Promise.all(Array.from({ length: Math.min(n, items.length) }, run));
}

/* KEV: GitHub 미러(CORS 허용), 6시간 캐시 */
let kevMap = null, kevMeta = null;
async function loadKev() {
  if (kevMap) return kevMap;
  const c = store.get('kev', null);
  if (c && Date.now() - c.t < 6 * 3600e3) { kevMap = new Map(c.d); kevMeta = c.m; return kevMap; }
  try {
    const d = await getJson('https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json', {}, 40000);
    const arr = d.vulnerabilities.map(v => [v.cveID, [v.dateAdded, v.dueDate, v.knownRansomwareCampaignUse, v.vulnerabilityName, v.requiredAction, v.vendorProject, v.product]]);
    const latest = [...arr].sort((a, b) => b[1][0].localeCompare(a[1][0])).slice(0, 12);
    kevMeta = { ver: d.catalogVersion, count: d.count, latest, at: Date.now() };
    kevMap = new Map(arr);
    store.set('kev', { t: Date.now(), d: arr, m: kevMeta });
  } catch (e) {
    if (c) { kevMap = new Map(c.d); kevMeta = c.m; } else throw e;
  }
  return kevMap;
}

/* EPSS: 한 번에 최대 80건 */
const epssCache = new Map();
async function loadEpss(cves) {
  const need = [...new Set(cves)].filter(c => !epssCache.has(c));
  for (let i = 0; i < need.length; i += 80) {
    const chunk = need.slice(i, i + 80);
    const d = await getJson('https://api.first.org/data/v1/epss?cve=' + chunk.join(','));
    chunk.forEach(c => epssCache.set(c, null));
    for (const r of d?.data || []) epssCache.set(r.cve, { e: +r.epss, p: +r.percentile, d: r.date });
  }
}

/* CVE.org 원본 레코드(cvelistV5): CNA 점수 + CISA ADP(Vulnrichment) */
const cveCache = new Map();
function loadCveRec(id) {
  const m = id.match(/^CVE-(\d{4})-(\d+)$/); if (!m) return Promise.resolve(null);
  if (!cveCache.has(id)) {
    const url = `https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/${m[1]}/${Math.floor(+m[2] / 1000)}xxx/${id}.json`;
    cveCache.set(id, getJson(url).then(parseCve).catch(() => null));
  }
  return cveCache.get(id);
}
function metricsToScores(metrics, src) {
  const out = [];
  for (const m of metrics || []) for (const k of ['cvssV4_0', 'cvssV3_1', 'cvssV3_0', 'cvssV2_0']) {
    const x = m[k]; if (x && x.baseScore != null) out.push({ src, ver: k.slice(5).replace('_', '.'), score: +x.baseScore, vec: x.vectorString || '', sev: x.baseSeverity || sevOf(+x.baseScore) });
  }
  return out;
}
function cwesOf(pts, into) {
  for (const pt of pts || []) for (const d of pt.descriptions || []) {
    if (d.cweId && !into.some(c => c.id === d.cweId)) into.push({ id: d.cweId, t: (d.description || '').replace(/^CWE-\d+:?\s*/, '') });
  }
}
function parseCve(rec) {
  if (!rec?.containers?.cna) return null;
  const cna = rec.containers.cna, name = cna.providerMetadata?.shortName || 'CNA';
  const r = {
    cna: name, title: cna.title || '', state: rec.cveMetadata?.state, published: rec.cveMetadata?.datePublished,
    desc: (cna.descriptions || []).find(d => (d.lang || '').startsWith('en'))?.value || (cna.descriptions || [])[0]?.value || '',
    scores: metricsToScores(cna.metrics, `CNA (${name})`), cwe: [], refs: (cna.references || []).map(x => x.url), ssvc: null, adpKev: null
  };
  cwesOf(cna.problemTypes, r.cwe);
  for (const a of rec.containers.adp || []) {
    const sn = a.providerMetadata?.shortName || 'ADP';
    if (sn === 'CVE') continue;
    r.scores.push(...metricsToScores(a.metrics, sn === 'CISA-ADP' ? 'CISA ADP' : sn));
    for (const m of a.metrics || []) {
      if (m.other?.type === 'ssvc') r.ssvc = Object.assign({}, ...(m.other.content.options || []));
      if (m.other?.type === 'kev') r.adpKev = m.other.content;
    }
    cwesOf(a.problemTypes, r.cwe);
  }
  return r;
}

/* NVD API 2.0 */
/* NVD 호출 간격 조절: 키가 없으면 30초에 5회 제한이라 6.5초 간격, 키가 있으면 0.7초 */
let nvdLast = 0, nvdChain = Promise.resolve();
function nvdSlot() {
  const p = nvdChain.then(async () => { const w = nvdLast + (cfg.nvdKey ? 700 : 6500) - Date.now(); if (w > 0) await new Promise(r => setTimeout(r, w)); nvdLast = Date.now(); });
  nvdChain = p.catch(() => {});
  return p;
}
async function nvdGet(url) {
  for (let t = 0; t < 2; t++) {
    await nvdSlot();
    try {
      if (cfg.nvdKey) { try { return await getJson(url, { headers: { apiKey: cfg.nvdKey } }, 60000); } catch {} }
      return await getJson(url, {}, 60000);
    } catch (e) { if (t || !/ 40[34]| 429| 50\d/.test(e.message)) throw e; nvdLast = Date.now() + 4000; }
  }
}
function nvdScores(c) {
  const s = [], M = c.metrics || {};
  for (const [k, ver] of [['cvssMetricV40', '4.0'], ['cvssMetricV31', '3.1'], ['cvssMetricV30', '3.0'], ['cvssMetricV2', '2.0']])
    for (const m of M[k] || []) if (m.type === 'Primary') s.push({ src: 'NVD', ver, score: +m.cvssData.baseScore, vec: m.cvssData.vectorString, sev: m.cvssData.baseSeverity || m.baseSeverity || sevOf(+m.cvssData.baseScore) });
  return s;
}
async function loadNvd(id) {
  const d = await nvdGet('https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=' + enc(id));
  const c = d?.vulnerabilities?.[0]?.cve; if (!c) return null;
  const cpes = [];
  for (const cf of c.configurations || []) for (const n of cf.nodes || []) for (const m of n.cpeMatch || []) if (m.vulnerable) {
    const p = m.criteria.split(':');
    const rng = [m.versionStartIncluding && '≥ ' + m.versionStartIncluding, m.versionStartExcluding && '> ' + m.versionStartExcluding, m.versionEndExcluding && '< ' + m.versionEndExcluding, m.versionEndIncluding && '≤ ' + m.versionEndIncluding].filter(Boolean).join(', ');
    cpes.push({ vendor: p[3], product: p[4], ver: rng || (p[5] === '*' ? '전체' : p[5]) });
  }
  return { status: c.vulnStatus, scores: nvdScores(c), cpes: [...new Map(cpes.map(x => [x.vendor + x.product + x.ver, x])).values()].slice(0, 40), desc: (c.descriptions || []).find(x => x.lang === 'en')?.value || '' };
}

/* ---------- NVD 제품(CPE) 기준 조회: 패키지 저장소에 없는 C/C++·서버 소프트웨어용 ---------- */
const NVD = 'https://services.nvd.nist.gov/rest/json/';
const CPE_MAP = {
  sqlite: ['sqlite:sqlite'], sqlite3: ['sqlite:sqlite'], openssl: ['openssl:openssl'], libssl: ['openssl:openssl'], nginx: ['f5:nginx', 'nginx:nginx'],
  tomcat: ['apache:tomcat'], 'apache tomcat': ['apache:tomcat'], httpd: ['apache:http_server'], apache: ['apache:http_server'], 'apache httpd': ['apache:http_server'], 'apache http server': ['apache:http_server'],
  curl: ['haxx:curl', 'haxx:libcurl'], libcurl: ['haxx:libcurl', 'haxx:curl'], zlib: ['zlib:zlib'], openssh: ['openbsd:openssh'], glibc: ['gnu:glibc'], bash: ['gnu:bash'],
  busybox: ['busybox:busybox'], ffmpeg: ['ffmpeg:ffmpeg'], imagemagick: ['imagemagick:imagemagick'], libxml2: ['xmlsoft:libxml2'], libpng: ['libpng:libpng'], libjpeg: ['ijg:libjpeg'],
  'libjpeg-turbo': ['libjpeg-turbo:libjpeg-turbo'], expat: ['libexpat_project:libexpat'], libexpat: ['libexpat_project:libexpat'], pcre: ['pcre:pcre'], pcre2: ['pcre:pcre2'],
  sudo: ['sudo_project:sudo'], samba: ['samba:samba'], haproxy: ['haproxy:haproxy'], squid: ['squid-cache:squid'], vim: ['vim:vim'], wget: ['gnu:wget'], gnutls: ['gnu:gnutls'],
  xz: ['tukaani:xz'], 'xz-utils': ['tukaani:xz'], systemd: ['systemd_project:systemd'], openjdk: ['oracle:openjdk'], jdk: ['oracle:jdk'], jre: ['oracle:jre'],
  linux: ['linux:linux_kernel'], kernel: ['linux:linux_kernel'], 'linux kernel': ['linux:linux_kernel'], nodejs: ['nodejs:node.js'], 'node.js': ['nodejs:node.js'], php: ['php:php'],
  mysql: ['oracle:mysql'], mariadb: ['mariadb:mariadb'], postgresql: ['postgresql:postgresql'], bind: ['isc:bind'], bind9: ['isc:bind'], ntp: ['ntp:ntp'], exim: ['exim:exim'],
  postfix: ['postfix:postfix'], 'apache struts': ['apache:struts'], struts: ['apache:struts'], jenkins: ['jenkins:jenkins'], git: ['git-scm:git'], libtiff: ['libtiff:libtiff'],
  freetype: ['freetype:freetype'], libwebp: ['webmproject:libwebp'], giflib: ['giflib_project:giflib'], libssh: ['libssh:libssh'], libssh2: ['libssh2:libssh2'], 'c-ares': ['c-ares:c-ares'],
  nghttp2: ['nghttp2:nghttp2'], 'mbed tls': ['arm:mbed_tls'], mbedtls: ['arm:mbed_tls'], wolfssl: ['wolfssl:wolfssl'], libarchive: ['libarchive:libarchive'], tar: ['gnu:tar'],
  coreutils: ['gnu:coreutils'], iis: ['microsoft:internet_information_services'], 'apache kafka': ['apache:kafka'], elasticsearch: ['elastic:elasticsearch'],
  kibana: ['elastic:kibana'], grafana: ['grafana:grafana'], 'apache activemq': ['apache:activemq'], openvpn: ['openvpn:openvpn'],
  dnsmasq: ['thekelleys:dnsmasq'], lighttpd: ['lighttpd:lighttpd'], memcached: ['memcached:memcached'], redis: ['redis:redis'], mongodb: ['mongodb:mongodb']
};
const normName = s => String(s || '').trim().toLowerCase().replace(/\s+/g, ' ');
const cpeKnown = n => !!CPE_MAP[normName(n)];
const cpeCache = new Map(Object.entries(store.get('cpemap', {})));
async function findCpe(name) {
  const k = normName(name);
  if (CPE_MAP[k]) return CPE_MAP[k];
  if (cpeCache.has(k)) return cpeCache.get(k);
  const d = await nvdGet(NVD + 'cpes/2.0?keywordSearch=' + enc(k) + '&resultsPerPage=500');
  const cnt = new Map();
  for (const p of d?.products || []) { const s = p.cpe.cpeName.split(':'); const vp = s[3] + ':' + s[4]; cnt.set(vp, (cnt.get(vp) || 0) + 1); }
  const want = k.replace(/[\s.\-]+/g, '_');
  const prods = [...cnt.entries()].sort((x, y) => y[1] - x[1]);
  let hit = prods.filter(([vp]) => vp.split(':')[1].replace(/[\s.\-]+/g, '_') === want);
  if (!hit.length && prods.length && prods[0][1] >= 0.6 * [...cnt.values()].reduce((x, y) => x + y, 0)) hit = [prods[0]];
  const res = hit.slice(0, 2).map(x => x[0]);
  cpeCache.set(k, res); store.set('cpemap', Object.fromEntries(cpeCache));
  return res;
}
/* 이 CVE가 vendor:product 의 해당 버전에 영향을 주는지: NVD 설정의 버전 범위를 직접 비교 */
function cpeAffects(c, vp, ver) {
  let hit = false; const fixes = [];
  for (const cf of c.configurations || []) for (const n of cf.nodes || []) for (const m of n.cpeMatch || []) {
    if (!m.vulnerable) continue;
    const p = m.criteria.split(':'); if (p[3] + ':' + p[4] !== vp) continue;
    let ok = true;
    if (ver) {
      if (p[5] !== '*' && p[5] !== '-') ok = cmpVer(ver, p[5]) === 0;
      else {
        if (m.versionStartIncluding && cmpVer(ver, m.versionStartIncluding) < 0) ok = false;
        if (m.versionStartExcluding && cmpVer(ver, m.versionStartExcluding) <= 0) ok = false;
        if (m.versionEndIncluding && cmpVer(ver, m.versionEndIncluding) > 0) ok = false;
        if (m.versionEndExcluding && cmpVer(ver, m.versionEndExcluding) >= 0) ok = false;
      }
    }
    if (ok) { hit = true; if (m.versionEndExcluding) fixes.push(m.versionEndExcluding); }
  }
  if (!hit) return null;
  fixes.sort(cmpVer);
  return { fix: (ver ? fixes.find(f => cmpVer(f, ver) > 0) : fixes[fixes.length - 1]) || '' };
}
async function nvdByCpe(vps, ver, onProg) {
  const out = new Map(); let truncated = false;
  for (const vp of vps) {
    let start = 0, total = 1, page = 0;
    while (start < total) {
      if (++page > 10) { truncated = true; break; }
      onProg && onProg(`NVD에서 ${vp} 취약점 목록 받는 중${start ? ` ${start}/${total}` : ''}… (API 키가 없으면 요청마다 몇 초씩 기다립니다)`);
      const d = await nvdGet(`${NVD}cves/2.0?virtualMatchString=${enc('cpe:2.3:*:' + vp)}&resultsPerPage=2000&startIndex=${start}`);
      total = d?.totalResults || 0;
      for (const { cve: c } of d?.vulnerabilities || []) {
        const r = cpeAffects(c, vp, ver); if (!r) continue;
        const ex = out.get(c.id);
        if (!ex) out.set(c.id, { c, fix: r.fix, vp }); else if (r.fix && (!ex.fix || cmpVer(r.fix, ex.fix) > 0)) ex.fix = r.fix;
      }
      start += 2000;
    }
  }
  return { list: [...out.values()], truncated };
}
const labelOf = i => i.n + (i.v ? '@' + i.v : '');
function addNvd(map, c, info, fix) {
  let it = map.get(c.id);
  if (!it) map.set(c.id, it = { key: c.id, cve: c.id, ids: [c.id], summary: '', scores: [], ghsaSev: '', pkgs: [], ecos: new Set() });
  it.summary = it.summary || ((c.descriptions || []).find(x => x.lang === 'en')?.value || '').slice(0, 220);
  it.nvd = it.nvd || { status: c.vulnStatus, scores: nvdScores(c) };
  const label = labelOf(info);
  if (!it.pkgs.some(p => p.label === label)) it.pkgs.push({ label, n: info.n, v: info.v, e: 'NVD', fix });
  it.ecos.add('NVD');
  return it;
}

/* ---------- CVSS 3.x 계산 (OSV는 벡터만 제공) ---------- */
function cvss3(vec) {
  const m = Object.fromEntries(vec.split('/').slice(1).map(x => x.split(':')));
  const W = { AV: { N: .85, A: .62, L: .55, P: .2 }, AC: { L: .77, H: .44 }, UI: { N: .85, R: .62 }, CIA: { H: .56, L: .22, N: 0 } };
  const sc = m.S === 'C';
  const PR = { N: .85, L: sc ? .68 : .62, H: sc ? .5 : .27 }[m.PR];
  const [av, ac, ui, c, i, a] = [W.AV[m.AV], W.AC[m.AC], W.UI[m.UI], W.CIA[m.C], W.CIA[m.I], W.CIA[m.A]];
  if ([av, ac, ui, c, i, a, PR].some(x => x == null)) return null;
  const iss = 1 - (1 - c) * (1 - i) * (1 - a);
  const imp = sc ? 7.52 * (iss - 0.029) - 3.25 * Math.pow(iss - 0.02, 15) : 6.42 * iss;
  const ex = 8.22 * av * ac * PR * ui;
  const ru = x => { const n = Math.round(x * 100000); return n % 10000 === 0 ? n / 100000 : (Math.floor(n / 10000) + 1) / 10; };
  if (imp <= 0) return 0;
  return sc ? ru(Math.min(1.08 * (imp + ex), 10)) : ru(Math.min(imp + ex, 10));
}

/* ---------- 버전 비교 / 수정 버전 ---------- */
function cmpVer(a, b) {
  // 1.1.1k > 1.1.1 (OpenSSL식 문자 접미사), 2.0.0rc1 < 2.0.0 (사전 배포)
  const PRE = /^(a\d|b\d|alpha|beta|rc|cr|pre|preview|dev|snapshot|m\d|ea)/i;
  const seg = s => { const m = String(s).match(/^(\d*)(.*)$/); return [m[1] === '' ? -1 : +m[1], m[2]]; };
  const A = String(a).replace(/^v/, '').split(/[.\-+_:~]/), B = String(b).replace(/^v/, '').split(/[.\-+_:~]/);
  for (let i = 0; i < Math.max(A.length, B.length); i++) {
    const x = A[i] ?? '', y = B[i] ?? '';
    if (x === y) continue;
    if (x === '' || y === '') { const t = x || y; if (/^0+$/.test(t)) continue; const longer = PRE.test(t) ? -1 : 1; return y === '' ? longer : -longer; }
    const [nx, sx] = seg(x), [ny, sy] = seg(y);
    if (nx !== ny) return nx - ny;
    if (sx === sy) continue;
    if (!sx) return PRE.test(sy) ? 1 : -1;
    if (!sy) return PRE.test(sx) ? -1 : 1;
    return sx < sy ? -1 : 1;
  }
  return 0;
}
const samePkg = (aff, name, eco) => aff.package && aff.package.name.toLowerCase() === name.toLowerCase() && (!eco || aff.package.ecosystem.startsWith(eco.split(':')[0]));
function fixesFor(v, name, eco) {
  const f = new Set();
  for (const a of v.affected || []) if (!name || samePkg(a, name, eco))
    for (const r of a.ranges || []) if (r.type !== 'GIT') for (const e of r.events || []) if (e.fixed) f.add(e.fixed);
  return [...f].sort(cmpVer);
}
function pickFix(fixes, ver) {
  if (!fixes.length) return null;
  if (!ver) return fixes[fixes.length - 1];
  return fixes.find(f => cmpVer(f, ver) > 0) || fixes[fixes.length - 1];
}

/* ---------- 항목 모델 & 우선순위 ---------- */
const cveOf = v => v.id.startsWith('CVE-') ? v.id : (v.aliases || []).find(a => a.startsWith('CVE-')) || null;
function osvScores(v) {
  const src = 'OSV (' + v.id.split('-')[0] + ')';
  return (v.severity || []).map(s => {
    const ver = s.type === 'CVSS_V4' ? '4.0' : s.type === 'CVSS_V3' ? (s.score.startsWith('CVSS:3.0') ? '3.0' : '3.1') : s.type === 'CVSS_V2' ? '2.0' : s.type;
    const score = s.type === 'CVSS_V3' ? cvss3(s.score) : null;
    return { src, ver, score, vec: s.score, sev: score != null ? sevOf(score) : '' };
  });
}
function addOsv(map, v, pkgInfo) {
  const cve = cveOf(v), key = cve || v.id;
  let it = map.get(key);
  if (!it) map.set(key, it = { key, cve, ids: [], summary: '', scores: [], ghsaSev: '', fixes: [], pkgs: [], ecos: new Set() });
  if (!it.ids.includes(v.id)) it.ids.push(v.id);
  it.summary = it.summary || v.summary || (v.details || '').slice(0, 220);
  for (const s of osvScores(v)) if (!it.scores.some(x => x.src === s.src && x.vec === s.vec)) it.scores.push(s);
  const gs = v.database_specific?.severity; if (gs) it.ghsaSev = gs === 'MODERATE' ? 'MEDIUM' : gs;
  if (pkgInfo) {
    const fx = pickFix(fixesFor(v, pkgInfo.n, pkgInfo.e), pkgInfo.v);
    const label = pkgInfo.n + (pkgInfo.v ? '@' + pkgInfo.v : '');
    const ex = it.pkgs.find(p => p.label === label);
    if (!ex) it.pkgs.push({ label, n: pkgInfo.n, v: pkgInfo.v, e: pkgInfo.e, fix: fx });
    else if (fx && (!ex.fix || cmpVer(fx, ex.fix) > 0)) ex.fix = fx;
    if (pkgInfo.e) it.ecos.add(pkgInfo.e);
  }
  return it;
}
function allScores(it) {
  return [...(it.nvd?.scores || []), ...(it.rec?.scores || []), ...it.scores];
}
function bestScore(it) {
  const s = allScores(it).filter(x => x.score != null);
  const modern = s.filter(x => x.ver !== '2.0');
  const pool_ = modern.length ? modern : s;
  return pool_.length ? pool_.reduce((a, b) => b.score > a.score ? b : a) : null;
}
function mismatch(it) {
  const s = allScores(it).filter(x => x.score != null && x.ver !== '2.0').map(x => x.score);
  return s.length > 1 && Math.max(...s) - Math.min(...s) >= 1;
}
function assess(it) {
  const r = []; let p = 3;
  const lvl = (n, why) => { p = Math.min(p, n); r.push(why); };
  it.kev = it.cve && kevMap ? kevMap.get(it.cve) || null : null;
  it.epss = it.cve ? epssCache.get(it.cve) || null : null;
  const ssvc = it.rec?.ssvc, e = it.epss, best = bestScore(it);
  if (it.kev) lvl(0, 'CISA KEV에 등재됨 (실제 악용 확인)' + (it.kev[2] === 'Known' ? ', 랜섬웨어에 사용됨' : ''));
  if (e && e.e >= cfg.tCrit) lvl(0, `EPSS ${pct(e.e)}: 30일 안에 악용될 확률이 매우 높음`);
  if (ssvc?.Exploitation === 'active') lvl(0, 'SSVC: 실제 악용 중(active)');
  if (best && best.score >= 9) lvl(1, `CVSS ${best.score} (${best.src}, v${best.ver}) 치명`);
  if (e && e.e >= cfg.tHigh && e.e < cfg.tCrit) lvl(1, `EPSS ${pct(e.e)}: 악용 가능성 높음`);
  if (ssvc?.Exploitation === 'poc' && ssvc?.Automatable === 'yes') lvl(1, 'SSVC: PoC 공개 + 자동화 가능');
  if (best && best.score >= 7 && best.score < 9) lvl(2, `CVSS ${best.score} (${best.src}) 높음`);
  if (!best && it.ghsaSev === 'CRITICAL') lvl(1, 'GHSA 심각도 치명 (수치 점수 없음)');
  if (!best && it.ghsaSev === 'HIGH') lvl(2, 'GHSA 심각도 높음 (수치 점수 없음)');
  if (!r.length) r.push(best ? `CVSS ${best.score} (${best.src})` : it.ghsaSev ? `GHSA 심각도 ${SEV_KO[it.ghsaSev] || it.ghsaSev}` : '점수 정보 없음');
  it.p = p; it.reasons = r; it.best = best; it.mis = mismatch(it);
  return it;
}
const sortItems = a => a.sort((x, y) => x.p - y.p || (y.epss?.e || 0) - (x.epss?.e || 0) || (y.best?.score || 0) - (x.best?.score || 0));

/* ---------- 렌더 조각 ---------- */
const priTag = p => `<span class="pri" style="--c:${PRI[p].c}">${PRI[p].k}</span>`;
function card(it, showPkg) {
  const b = it.best, fix = it.pkgs.map(p => p.fix).filter(Boolean);
  const tags = [
    it.kev && '<span class="tag kev">KEV</span>',
    it.epss && `<span class="tag">EPSS ${pct(it.epss.e)}</span>`,
    b ? `<span class="tag">CVSS ${b.score}</span>` : it.ghsaSev && `<span class="tag">${esc(SEV_KO[it.ghsaSev] || it.ghsaSev)}</span>`,
    it.mis && '<span class="tag warn">점수 불일치</span>',
    fix.length && `<span class="tag">수정 ${esc([...new Set(fix)].join(', '))}</span>`
  ].filter(Boolean).join('');
  const pk = showPkg && it.pkgs.length ? `<p>${esc(it.pkgs.map(p => p.label).join(', '))}</p>` : '';
  return `<li><a class="card" style="--c:${PRI[it.p].c}" href="#v/${enc(it.key)}">
    <div class="top">${priTag(it.p)}<span class="id">${esc(it.key)}</span>${tags}</div>
    ${pk}<p>${esc(it.summary || it.rec?.title || it.rec?.desc || '')}</p></a></li>`;
}
function summaryBar(items, filter) {
  return `<div class="sum" role="group" aria-label="우선순위 필터">${PRI.map((x, i) =>
    `<button data-f="${i}" style="--c:${x.c}" aria-pressed="${filter === i}"><b>${items.filter(it => it.p === i).length}</b><span>${x.k}</span></button>`).join('')}</div>`;
}
const loading = msg => `<p class="prog" id="prog">${esc(msg)}</p>`;
const setProg = (my, msg) => { if (my === navId) { const el = $('#prog'); if (el) el.textContent = msg; } };

/* 결과 목록 공통: 필터 + 점진적 보강(cvelist) */
function mountList(my, items, head, opts = {}) {
  let filter = null;
  const draw = () => {
    if (my !== navId) return;
    items.forEach(assess); sortItems(items);
    const shown = filter == null ? items : items.filter(it => it.p === filter);
    $('#res').innerHTML = summaryBar(items, filter) + (opts.extra ? opts.extra(items) : '') +
      (shown.length ? `<ul class="list">${shown.map(it => card(it, opts.showPkg)).join('')}</ul>` : '<p class="mute">해당 항목이 없습니다.</p>');
  };
  view.innerHTML = head + '<div id="res"></div><p class="prog" id="prog"></p>';
  $('#res').addEventListener('click', e => { const b = e.target.closest('[data-f]'); if (!b) return; filter = filter === +b.dataset.f ? null : +b.dataset.f; draw(); });
  draw();
  const cves = items.filter(it => it.cve && !(opts.lite && it.nvd));
  if (!cves.length) { setProg(my, ''); return; }
  let last = 0;
  setProg(my, `CVE.org·CISA 점수 수집 중 0/${cves.length}`);
  pool(cves, 8, async it => { it.rec = await loadCveRec(it.cve); }, (d, n) => {
    if (my !== navId) return;
    setProg(my, d < n ? `CVE.org·CISA 점수 수집 중 ${d}/${n}` : `점수 수집 완료 · ${new Date().toLocaleTimeString()}`);
    if (d === n || Date.now() - last > 400) { last = Date.now(); draw(); }
  });
}

/* ---------- 화면: 홈 ---------- */
const EXAMPLES = [['log4j-core 2.14.1', 'Maven', 'org.apache.logging.log4j:log4j-core', '2.14.1'], ['lodash 4.17.20', 'npm', 'lodash', '4.17.20'], ['requests 2.19.0', 'PyPI', 'requests', '2.19.0'], ['CVE-2024-3094']];
function showHome() {
  const watch = store.get('watch', []), recent = store.get('recent', []);
  view.innerHTML = `
    <h1>오픈소스 취약점,<br>지금 바로 확인하세요</h1>
    <p class="mute">패키지와 버전을 입력하면 OSV, NVD, CISA KEV, EPSS를 한 번에 조회해 무엇부터 고쳐야 하는지 알려 줍니다.</p>
    <div class="chips">${EXAMPLES.map(x => `<a class="chip" style="border:1px solid var(--line);text-decoration:none" href="${x[1] ? `#p/${enc(x[1])}/${enc(x[2])}/${enc(x[3])}` : '#v/' + x[0]}">${esc(x[0])}</a>`).join('')}</div>
    <a class="card bulk" href="#b"><b>여러 개를 한 번에 점검</b><p>라이브러리 목록을 붙여 넣거나 엑셀을 올리면 표로 정리하고 엑셀로 내려받을 수 있습니다 →</p></a>
    <h2>관심 패키지 <span class="mute" style="font-size:14px;font-weight:400">${watch.length}개</span></h2>
    ${watch.length ? `<ul class="list">${watch.map(w => `<li><a class="card" href="#p/${enc(w.e)}/${enc(w.n)}/${enc(w.v)}"><div class="top"><span class="id">${esc(w.n)}${w.v ? ' ' + esc(w.v) : ''}</span><span class="tag">${esc(w.e)}</span></div></a></li>`).join('')}</ul>
      <p><a href="#w"><button class="primary">관심 패키지 모두 점검</button></a></p>` : '<p class="mute">패키지 조회 화면에서 ☆를 누르면 여기에 추가됩니다.</p>'}
    ${recent.length ? `<h2>최근 조회</h2><div class="chips">${recent.map(r => `<a class="chip" style="border:1px solid var(--line);text-decoration:none" href="${esc(r.h)}">${esc(r.l)}</a>`).join('')}</div>` : ''}
    <h2>CISA KEV 최근 등재</h2><div id="kevNew">${loading('KEV 목록을 불러오는 중…')}</div>`;
  const my = navId;
  loadKev().then(() => {
    if (my !== navId) return;
    $('#kevNew').innerHTML = `<p class="hint">카탈로그 ${esc(kevMeta.ver)} · 전체 ${kevMeta.count}건 · 실제 악용이 확인된 취약점입니다</p>
      <ul class="list">${kevMeta.latest.map(([id, k]) => `<li><a class="card" style="--c:var(--p0)" href="#v/${enc(id)}"><div class="top"><span class="id">${esc(id)}</span><span class="tag">${esc(k[0])} 등재</span>${k[2] === 'Known' ? '<span class="tag kev">랜섬웨어</span>' : ''}</div><p>${esc(k[5] + ' ' + k[6] + ' · ' + k[3])}</p></a></li>`).join('')}</ul>`;
  }).catch(e => { if (my === navId) $('#kevNew').innerHTML = `<p class="err">KEV를 불러오지 못했습니다: ${esc(e.message)}</p>`; });
}

/* ---------- 화면: 패키지 ---------- */
function addRecent(l, h) {
  const r = store.get('recent', []).filter(x => x.h !== h); r.unshift({ l, h }); store.set('recent', r.slice(0, 8));
}
async function showPkg(eco, name, ver) {
  const my = navId;
  if (eco === 'nvd') return showCpe(name, ver, '');
  const ecos = eco === 'auto' ? autoEcos(name) : [eco];
  addRecent(name + (ver ? ' ' + ver : ''), location.hash);
  if (eco === 'auto' && (cpeKnown(name) || /\s/.test(name))) return showCpe(name, ver, '');
  view.innerHTML = loading(`${ecos.join(', ')}에서 ${name} ${ver} 조회 중…`);
  const kevP = loadKev().catch(() => null);
  const res = await Promise.allSettled(ecos.map(e => osvQuery({ package: { name, ecosystem: e }, ...(ver ? { version: ver } : {}) }).then(v => ({ e, v }))));
  if (my !== navId) return;
  const errs = res.filter(r => r.status === 'rejected').map(r => r.reason.message);
  const hits = res.filter(r => r.status === 'fulfilled' && r.value.v.length).map(r => r.value);
  const map = new Map();
  for (const h of hits) for (const v of h.v) addOsv(map, v, { n: name, v: ver, e: h.e });
  const items = [...map.values()];
  setProg(my, 'KEV·EPSS 확인 중…');
  await Promise.allSettled([kevP, loadEpss(items.filter(i => i.cve).map(i => i.cve))]);
  if (my !== navId) return;
  const watch = store.get('watch', []);
  const starred = watch.some(w => w.e === eco && w.n === name && w.v === ver);
  const ecoTxt = hits.length ? hits.map(h => h.e).join(', ') : ecos.join(', ');
  const head = `<h1>${esc(name)} ${esc(ver)}</h1>
    <div class="chips"><span class="tag">${esc(ecoTxt)}</span>${ver ? '' : '<span class="tag warn">버전 미지정: 과거 전체 취약점</span>'}
      <button class="chip star" id="star" aria-pressed="${starred}">${starred ? '★ 관심 패키지' : '☆ 관심 등록'}</button></div>
    ${errs.length ? `<p class="err">일부 조회 실패: ${esc(errs.join(' / '))}</p>` : ''}`;
  if (!items.length && !errs.length && eco === 'auto') return showCpe(name, ver, `패키지 저장소(${ecoTxt})에서 찾지 못해 NVD 제품 정보로 찾았습니다.`);
  if (!items.length) {
    view.innerHTML = head + `<div class="box"><b>${errs.length ? '조회하지 못했습니다' : '알려진 취약점이 없습니다'}</b>
      <p class="mute">${esc(ecoTxt)} 기준입니다. 이름 표기(예: Maven은 <code>groupId:artifactId</code>)나 생태계 선택을 확인하세요. OpenSSL·nginx 같은 C/C++ 제품은 NVD 키워드 검색이 더 잘 맞습니다.</p>
      <a href="#nvd/${enc(name + (ver ? ' ' + ver : ''))}"><button>NVD 키워드로 검색</button></a></div>`;
  } else {
    mountList(my, items, head, {
      extra: its => {
        const fx = its.flatMap(i => i.pkgs.map(p => p.fix)).filter(Boolean).sort(cmpVer);
        const nofix = its.filter(i => !i.pkgs.some(p => p.fix)).length;
        return ver && fx.length ? `<div class="fix"><b>${esc(fx[fx.length - 1])} 이상</b>으로 올리면 수정 버전이 있는 취약점이 모두 해결됩니다.${nofix ? ` <span class="mute">(수정 버전 없음 ${nofix}건)</span>` : ''}</div>` : '';
      }
    });
  }
  $('#star').onclick = () => {
    let w = store.get('watch', []);
    const on = w.some(x => x.e === eco && x.n === name && x.v === ver);
    w = on ? w.filter(x => !(x.e === eco && x.n === name && x.v === ver)) : [...w, { e: eco, n: name, v: ver }];
    store.set('watch', w);
    $('#star').setAttribute('aria-pressed', !on); $('#star').textContent = on ? '☆ 관심 등록' : '★ 관심 패키지';
  };
}
async function showPurl(purl) {
  const my = navId; addRecent(purl, location.hash);
  view.innerHTML = loading(purl + ' 조회 중…');
  try {
    const [vs] = await Promise.all([osvQuery({ package: { purl } }), loadKev().catch(() => null)]);
    const m = purl.match(/^pkg:([^/]+)\/(.+?)(?:@([^?#]+))?(?:[?#].*)?$/) || [];
    const map = new Map(); vs.forEach(v => addOsv(map, v, { n: dec(m[2] || '').replace('/', m[1] === 'maven' ? ':' : '/'), v: dec(m[3] || ''), e: '' }));
    const items = [...map.values()];
    await loadEpss(items.filter(i => i.cve).map(i => i.cve)).catch(() => {});
    if (my !== navId) return;
    if (!items.length) { view.innerHTML = `<h1>${esc(purl)}</h1><div class="box">알려진 취약점이 없습니다.</div>`; return; }
    mountList(my, items, `<h1 style="overflow-wrap:anywhere">${esc(purl)}</h1>`);
  } catch (e) { if (my === navId) view.innerHTML = `<p class="err">${esc(e.message)}</p>`; }
}

/* ---------- 화면: NVD 제품(CPE) 기준 ---------- */
async function showCpe(name, ver, why) {
  const my = navId;
  view.innerHTML = `<h1>${esc(name)} ${esc(ver)}</h1>` + loading('NVD 제품 사전(CPE)에서 찾는 중…');
  try {
    const vps = await findCpe(name);
    if (my !== navId) return;
    if (!vps.length) return showNvd(name);
    const { list, truncated } = await nvdByCpe(vps, ver, m => setProg(my, m));
    if (my !== navId) return;
    const map = new Map();
    for (const x of list) addNvd(map, x.c, { n: name, v: ver }, x.fix);
    const items = [...map.values()];
    setProg(my, 'KEV·EPSS 확인 중…');
    await Promise.allSettled([loadKev(), loadEpss(items.map(i => i.cve))]);
    if (my !== navId) return;
    const head = `<h1>${esc(name)} ${esc(ver)}</h1>
      <div class="chips"><span class="tag">NVD 제품: ${esc(vps.join(', '))}</span>${ver ? '' : '<span class="tag warn">버전 미지정: 과거 전체 취약점</span>'}</div>
      <p class="hint">${why ? esc(why) + ' ' : ''}NVD에 등록된 영향 버전 범위와 입력한 버전을 직접 비교했습니다. NVD 분석이 아직 안 된 최신 CVE는 빠질 수 있습니다.${truncated ? ' 결과가 많아 일부만 받았습니다.' : ''}</p>`;
    if (!items.length) { view.innerHTML = head + `<div class="box"><b>해당 버전에 영향을 주는 CVE가 NVD에 없습니다</b><p class="mute"><a href="#nvd/${enc(name)}">NVD 키워드 검색으로 보기</a></p></div>`; return; }
    mountList(my, items, head, {
      lite: items.length > 150,
      extra: its => {
        const fx = its.flatMap(i => i.pkgs.map(p => p.fix)).filter(Boolean).sort(cmpVer);
        return ver && fx.length ? `<div class="fix"><b>${esc(fx[fx.length - 1])} 이상</b>으로 올리면 NVD에 수정 버전이 적힌 취약점이 모두 해결됩니다.</div>` : '';
      }
    });
  } catch (e) { if (my === navId) view.insertAdjacentHTML('beforeend', `<p class="err">NVD 조회 실패: ${esc(e.message)}. 잠시 뒤 다시 시도하거나 설정에서 NVD API 키를 넣어 주세요.</p>`); }
}

/* ---------- 화면: NVD 키워드 ---------- */
async function showNvd(kw) {
  const my = navId; addRecent('NVD: ' + kw, location.hash);
  view.innerHTML = loading(`NVD에서 "${kw}" 검색 중… (API 키가 없으면 느릴 수 있습니다)`);
  try {
    const base = 'https://services.nvd.nist.gov/rest/json/cves/2.0?keywordSearch=' + enc(kw);
    const first = await nvdGet(base + '&resultsPerPage=1');
    const tot = first?.totalResults || 0, n = 60;
    const d = tot <= 1 ? first : await nvdGet(base + `&resultsPerPage=${n}&startIndex=${Math.max(0, tot - n)}`);
    await loadKev().catch(() => null);
    const items = (d?.vulnerabilities || []).map(({ cve: c }) => ({
      key: c.id, cve: c.id, ids: [c.id], summary: (c.descriptions || []).find(x => x.lang === 'en')?.value || '',
      scores: [], ghsaSev: '', pkgs: [], ecos: new Set(), nvd: { status: c.vulnStatus, scores: nvdScores(c) }
    }));
    await loadEpss(items.map(i => i.cve)).catch(() => {});
    if (my !== navId) return;
    mountList(my, items, `<h1>NVD: ${esc(kw)}</h1><p class="hint">전체 ${tot}건 중 최근 ${items.length}건 · 키워드 일치라 버전 판정은 하지 않습니다. 상세 화면에서 영향 버전(CPE)을 확인하세요.</p>`);
  } catch (e) { if (my === navId) view.innerHTML = `<p class="err">NVD 검색 실패: ${esc(e.message)}. 잠시 후 다시 시도하거나 설정에서 API 키를 넣어 주세요.</p>`; }
}

/* ---------- 화면: 취약점 상세 ---------- */
function rangeTxt(a) {
  const out = [];
  for (const r of a.ranges || []) {
    if (r.type === 'GIT') continue;
    let intro = null;
    for (const e of r.events || []) {
      if (e.introduced != null) intro = e.introduced;
      if (e.fixed || e.last_affected || e.limit) {
        out.push(`${intro && intro !== '0' ? intro + ' 이상 ' : ''}${e.fixed ? e.fixed + ' 미만' : e.last_affected ? e.last_affected + ' 이하' : e.limit + ' 미만'}`);
        intro = null;
      }
    }
    if (intro != null) out.push(`${intro === '0' ? '모든 버전' : intro + ' 이상'} (수정 없음)`);
  }
  if (!out.length && a.versions?.length) out.push(a.versions.slice(0, 6).join(', ') + (a.versions.length > 6 ? ' …' : ''));
  return out.join('; ');
}
const SSVC_KO = { Exploitation: { none: '없음', poc: 'PoC 공개', active: '실제 악용 중' }, Automatable: { yes: '가능', no: '불가' }, 'Technical Impact': { partial: '부분', total: '전체' } };
async function showVuln(id) {
  const my = navId;
  view.innerHTML = loading(id + ' 조회 중…');
  let osv = null;
  try { osv = await osvVuln(id); } catch {}
  const cve = /^CVE-/i.test(id) ? id.toUpperCase() : osv ? cveOf(osv) : null;
  if (my !== navId) return;
  addRecent(id, location.hash);
  const it = { key: cve || osv?.id || id, cve, ids: [id], summary: osv?.summary || '', scores: [], ghsaSev: '', pkgs: [], ecos: new Set() };
  if (osv) addOsv(new Map([[it.key, it]]), osv);
  setProg(my, '여러 출처에서 점수를 모으는 중…');
  const [rec, nvd, , , related] = await Promise.allSettled([
    cve ? loadCveRec(cve) : null, cve ? loadNvd(cve) : null, loadKev(), cve ? loadEpss([cve]) : null,
    cve && osv && osv.id !== cve ? osvVuln(cve) : null
  ]);
  if (my !== navId) return;
  it.rec = rec.value || null; it.nvd = nvd.value || null;
  const osvAff = [...(osv?.affected || []), ...((related.value?.affected) || [])];
  if (related.value) addOsv(new Map([[it.key, it]]), related.value);
  assess(it);
  const kev = it.kev, ep = it.epss, ss = it.rec?.ssvc;
  const scores = allScores(it);
  const desc = it.rec?.desc || it.nvd?.desc || osv?.details || '';
  const aff = osvAff.filter(a => a.package).slice(0, 40);
  const cwe = it.rec?.cwe || [];
  const refs = [...new Set([...(it.rec?.refs || []), ...((osv?.references || []).map(r => r.url))])].slice(0, 15);
  const nvdErr = cve && nvd.status === 'rejected' ? `<p class="hint">NVD 조회 실패(${esc(nvd.reason.message)}). 호출 제한일 수 있으니 잠시 뒤 새로고침하세요.</p>` : '';
  const nvdNote = it.nvd && /Awaiting|Received|Undergoing|Deferred/.test(it.nvd.status) ? `<p class="hint">NVD 상태가 "${esc(it.nvd.status)}"입니다. 아직 NVD 분석 전이라 CNA·CISA 점수를 함께 보세요.</p>` : '';
  const sumText = [
    `${it.key} [${PRI[it.p].k}]`, ...it.reasons.map(r => '- ' + r),
    it.best ? `최고 CVSS: ${it.best.score} (${it.best.src} v${it.best.ver})` : '',
    ep ? `EPSS: ${pct(ep.e)} (상위 ${pct(1 - ep.p)})` : '', kev ? `KEV 등재 ${kev[0]}, 조치 기한 ${kev[1]}` : '',
    cve ? 'https://nvd.nist.gov/vuln/detail/' + cve : ''
  ].filter(Boolean).join('\n');
  view.innerHTML = `
    <h1 style="overflow-wrap:anywhere">${esc(it.key)}</h1>
    <p>${esc(it.rec?.title || osv?.summary || '')}</p>
    <div class="box" style="border-left:6px solid ${PRI[it.p].c}">
      ${priTag(it.p)} <b>${esc(PRI[it.p].act)}</b>
      <ul class="reasons">${it.reasons.map(r => `<li>${esc(r)}</li>`).join('')}</ul>
      <button id="copy" class="chip">요약 복사</button>
    </div>
    <h2>악용 지표</h2>
    <dl class="kv">
      <dt>CISA KEV</dt><dd>${kev ? `<b style="color:var(--p0)">등재됨</b> · ${esc(kev[0])} 등재 · 조치 기한 ${esc(kev[1])}${kev[2] === 'Known' ? ' · 랜섬웨어에 사용됨' : ''}<br><span class="mute">${esc(kev[4])}</span>` : '등재 안 됨'}</dd>
      <dt>EPSS</dt><dd>${ep ? `<b>${pct(ep.e)}</b> · 상위 ${pct(1 - ep.p)} · ${esc(ep.d)}<div class="bar" aria-hidden="true"><i style="width:${Math.max(1, ep.e * 100)}%"></i></div>` : '정보 없음'}</dd>
      <dt>SSVC (CISA)</dt><dd>${ss ? Object.entries(ss).map(([k, v]) => `${esc(k)}: <b>${esc(SSVC_KO[k]?.[v] || v)}</b>`).join(' · ') : '정보 없음'}</dd>
      ${it.nvd ? `<dt>NVD 상태</dt><dd>${esc(it.nvd.status)}</dd>` : ''}
    </dl>
    <h2>출처별 점수 ${it.mis ? '<span class="tag warn">점수 불일치</span>' : ''}</h2>
    ${nvdNote}${nvdErr}
    ${scores.length ? `<table class="stack"><thead><tr><th>출처</th><th>버전</th><th>점수</th><th>벡터</th></tr></thead><tbody>
      ${scores.map(s => `<tr><td>${esc(s.src)}</td><td>v${esc(s.ver)}</td><td><b>${s.score ?? '-'}</b> ${esc(SEV_KO[s.sev] || s.sev || '')}</td><td><code>${esc(s.vec)}</code></td></tr>`).join('')}
    </tbody></table>` : '<p class="mute">수치 점수가 아직 없습니다.</p>'}
    ${aff.length ? `<h2>영향받는 패키지 (OSV)</h2><table class="stack"><thead><tr><th>생태계</th><th>패키지</th><th>영향 범위</th></tr></thead><tbody>
      ${aff.map(a => `<tr><td>${esc(a.package.ecosystem)}</td><td><a href="#p/${enc(ECOS.some(e => e[0] === a.package.ecosystem) ? a.package.ecosystem : a.package.ecosystem.split(':')[0])}/${enc(a.package.name)}/">${esc(a.package.name)}</a></td><td>${esc(rangeTxt(a))}</td></tr>`).join('')}
    </tbody></table>` : ''}
    ${it.nvd?.cpes?.length ? `<h2>영향 제품 (NVD CPE)</h2><table class="stack"><thead><tr><th>벤더</th><th>제품</th><th>버전</th></tr></thead><tbody>
      ${it.nvd.cpes.map(c => `<tr><td>${esc(c.vendor)}</td><td>${esc(c.product)}</td><td>${esc(c.ver)}</td></tr>`).join('')}</tbody></table>` : ''}
    ${cwe.length ? `<h2>약점 유형 (CWE)</h2><p>${cwe.map(c => `<b>${esc(c.id)}</b> ${esc(c.t)}`).join('<br>')}</p>` : ''}
    ${desc ? `<h2>설명</h2><p style="white-space:pre-wrap;overflow-wrap:anywhere">${esc(desc.slice(0, 2000))}</p>` : ''}
    <h2>원문</h2>
    <div class="refs">
      ${cve ? `<a href="https://nvd.nist.gov/vuln/detail/${enc(cve)}" target="_blank" rel="noopener">NVD</a><a href="https://www.cve.org/CVERecord?id=${enc(cve)}" target="_blank" rel="noopener">CVE.org</a>` : ''}
      <a href="https://osv.dev/vulnerability/${enc(osv?.id || id)}" target="_blank" rel="noopener">OSV.dev</a>
      ${refs.map(u => `<a href="${esc(u)}" target="_blank" rel="noopener noreferrer">${esc(u)}</a>`).join('')}
    </div>
    ${!osv && !it.rec && !it.nvd ? `<p class="err">${esc(id)}에 대한 정보를 찾지 못했습니다.</p>` : ''}`;
  $('#copy').onclick = async e => {
    try { await navigator.clipboard.writeText(sumText); e.target.textContent = '복사됨'; }
    catch { e.target.textContent = '복사 실패'; }
  };
}

/* ---------- 화면: 관심 패키지 일괄 점검 ---------- */
async function showWatch() {
  const my = navId, w = store.get('watch', []);
  if (!w.length) { location.hash = ''; return; }
  view.innerHTML = '<h1>관심 패키지 점검</h1>' + loading('조회 중…');
  await loadKev().catch(() => null);
  const rows = w.map(x => ({ ...x, items: null, err: '' }));
  const draw = () => {
    if (my !== navId) return;
    view.innerHTML = `<h1>관심 패키지 점검</h1><table class="stack"><thead><tr><th>패키지</th><th>긴급</th><th>높음</th><th>전체</th></tr></thead><tbody>
      ${rows.map(r => `<tr><td><a href="#p/${enc(r.e)}/${enc(r.n)}/${enc(r.v)}"><b>${esc(r.n)}</b> ${esc(r.v)}</a></td>${r.items ? `<td style="color:var(--p0);font-weight:800">${r.items.filter(i => i.p === 0).length}</td><td style="color:var(--p1);font-weight:800">${r.items.filter(i => i.p === 1).length}</td><td>${r.items.length}</td>` : `<td colspan="3" class="mute">${r.err ? esc(r.err) : '조회 중…'}</td>`}</tr>`).join('')}
    </tbody></table><p class="hint">빠른 점검이라 CVE.org 점수는 빼고 OSV·KEV·EPSS만 반영했습니다. 패키지를 누르면 자세히 볼 수 있습니다.</p>`;
  };
  draw();
  await pool(rows, 4, async r => {
    try {
      const ecos = r.e === 'auto' ? autoEcos(r.n) : [r.e];
      const map = new Map();
      for (const e of ecos) for (const v of await osvQuery({ package: { name: r.n, ecosystem: e }, ...(r.v ? { version: r.v } : {}) })) addOsv(map, v, { n: r.n, v: r.v, e });
      const items = [...map.values()];
      await loadEpss(items.filter(i => i.cve).map(i => i.cve)).catch(() => {});
      r.items = items.map(assess);
    } catch (e) { r.err = e.message; }
  }, draw);
}

/* ---------- 목록 점검: 붙여넣기 / 엑셀 / lock·SBOM 파일 ---------- */
const ECO_ALIAS = {
  npm: 'npm', node: 'npm', nodejs: 'npm', 'node.js': 'npm', javascript: 'npm', js: 'npm', typescript: 'npm', ts: 'npm', yarn: 'npm', pnpm: 'npm',
  pypi: 'PyPI', python: 'PyPI', pip: 'PyPI', py: 'PyPI', maven: 'Maven', java: 'Maven', gradle: 'Maven', kotlin: 'Maven', jar: 'Maven', scala: 'Maven',
  go: 'Go', golang: 'Go', cargo: 'crates.io', rust: 'crates.io', crates: 'crates.io', nuget: 'NuGet', '.net': 'NuGet', dotnet: 'NuGet', 'c#': 'NuGet', csharp: 'NuGet',
  rubygems: 'RubyGems', ruby: 'RubyGems', gem: 'RubyGems', packagist: 'Packagist', php: 'Packagist', composer: 'Packagist',
  pub: 'Pub', dart: 'Pub', flutter: 'Pub', hex: 'Hex', elixir: 'Hex', erlang: 'Hex', swift: 'SwiftURL', cran: 'CRAN', hackage: 'Hackage', haskell: 'Hackage'
};
for (const [v] of ECOS) if (v !== 'auto' && v !== 'nvd') ECO_ALIAS[v.toLowerCase()] = v;
const ecoFrom = s => ECO_ALIAS[String(s || '').trim().toLowerCase()] || '';
const qv = (e, v) => e === 'Go' && /^\d/.test(v) ? 'v' + v : v;
const cleanVer = v => { const m = String(v || '').match(/\d[\w.\-+~:]*/); return m ? m[0].replace(/[.,;:]+$/, '') : ''; };
const isVer = t => /^[=^~<>!v]*\d/i.test(t) && !/[/@]/.test(t) && !/^\d+[a-z]{3,}/i.test(t);
/* OS·서버 소프트웨어: 패키지 저장소에 같은 이름의 다른 패키지가 있어 오판하기 쉬우므로 NVD로 안내 */
const NATIVE = new Set('openssl libssl nginx httpd apache curl libcurl zlib sqlite sqlite3 glibc openssh bash sudo busybox linux kernel ffmpeg imagemagick libxml2 libpng libjpeg libjpeg-turbo expat pcre pcre2 bind bind9 ntp samba exim postfix haproxy squid vim wget gnutls xz xz-utils systemd openjdk jdk jre nodejs'.split(' '));
/* Maven: artifactId만 적었을 때 흔한 라이브러리의 groupId 추정 */
const MVN_RULES = [
  [/^spring-boot/, 'org.springframework.boot'], [/^spring-security-/, 'org.springframework.security'], [/^spring-cloud-/, 'org.springframework.cloud'],
  [/^spring-(data|kafka|batch|integration|amqp|session|ldap|retry)/, m => 'org.springframework.' + m[1]], [/^spring-/, 'org.springframework'],
  [/^jackson-(databind|core|annotations)$/, 'com.fasterxml.jackson.core'], [/^jackson-dataformat-/, 'com.fasterxml.jackson.dataformat'], [/^jackson-datatype-/, 'com.fasterxml.jackson.datatype'],
  [/^log4j-/, 'org.apache.logging.log4j'], [/^log4j$/, 'log4j'], [/^netty(-|$)/, 'io.netty'], [/^tomcat-embed-/, 'org.apache.tomcat.embed'], [/^poi(-|$)/, 'org.apache.poi'],
  [/^commons-(lang3|text|collections4|compress|math3|csv|configuration2|dbcp2|pool2|email|vfs2|exec|imaging)$/, 'org.apache.commons'],
  [/^commons-(io|codec|fileupload|beanutils|collections|lang|logging|net|validator|digester|dbcp|pool|httpclient)$/, m => m[0]],
  [/^struts2-/, 'org.apache.struts'], [/^hibernate-validator$/, 'org.hibernate.validator'], [/^hibernate-/, 'org.hibernate'], [/^slf4j-/, 'org.slf4j'], [/^logback-/, 'ch.qos.logback'],
  [/^(bcprov|bcpkix|bcpg|bcutil)-/, 'org.bouncycastle'], [/^(httpclient|httpcore|httpmime|httpasyncclient)$/, 'org.apache.httpcomponents'], [/^(httpclient5|httpcore5)$/, 'org.apache.httpcomponents.client5'],
  [/^shiro-/, 'org.apache.shiro'], [/^kafka(-clients|_)/, 'org.apache.kafka'], [/^zookeeper$/, 'org.apache.zookeeper'], [/^guava$/, 'com.google.guava'], [/^gson$/, 'com.google.code.gson'],
  [/^protobuf-java/, 'com.google.protobuf'], [/^snakeyaml$/, 'org.yaml'], [/^xstream$/, 'com.thoughtworks.xstream'], [/^fastjson2?$/, m => m[0] === 'fastjson2' ? 'com.alibaba.fastjson2' : 'com.alibaba'],
  [/^okhttp$/, 'com.squareup.okhttp3'], [/^jsoup$/, 'org.jsoup'], [/^mybatis(-spring)?$/, 'org.mybatis'], [/^quartz$/, 'org.quartz-scheduler'], [/^(velocity|velocity-engine-core)$/, 'org.apache.velocity'],
  [/^freemarker$/, 'org.freemarker'], [/^thymeleaf/, 'org.thymeleaf'], [/^junit$/, 'junit'], [/^json-smart$/, 'net.minidev'], [/^nimbus-jose-jwt$/, 'com.nimbusds'], [/^jjwt/, 'io.jsonwebtoken'],
  [/^(xercesImpl)$/, 'xerces'], [/^dom4j$/, 'org.dom4j'], [/^activemq-/, 'org.apache.activemq'], [/^mysql-connector-java$/, 'mysql'], [/^mysql-connector-j$/, 'com.mysql'],
  [/^postgresql$/, 'org.postgresql'], [/^h2$/, 'com.h2database'], [/^ognl$/, 'ognl'], [/^(tika-core|tika-parsers)$/, 'org.apache.tika'], [/^(cxf-)/, 'org.apache.cxf'], [/^(axis2)/, 'org.apache.axis2'],
  [/^(lucene-core)$/, 'org.apache.lucene'], [/^(solr-core)$/, 'org.apache.solr'], [/^(groovy|groovy-all)$/, 'org.codehaus.groovy'], [/^(jetty-server|jetty-http|jetty-util)$/, 'org.eclipse.jetty'],
  [/^(undertow-core)$/, 'io.undertow'], [/^(kotlin-stdlib)/, 'org.jetbrains.kotlin'], [/^(reactor-netty|reactor-core)/, 'io.projectreactor'], [/^(spring)$/, 'org.springframework']
];
function mavenGuess(a) {
  if (!a || a.includes(':') || a.includes('/')) return '';
  for (const [re, g] of MVN_RULES) { const m = a.match(re); if (m) return (typeof g === 'function' ? g(m) : g) + ':' + a; }
  return '';
}
const SKIP = /^([-*•·]|\d+[.)]|implementation|api|compile|compileonly|runtimeonly|testimplementation|testcompile|annotationprocessor|kapt|require|import|from|install|add|-d|--save|--save-dev|-s|-g|dependency|dependencies)$/i;

/* 한 줄(또는 한 행의 셀들)을 { n, v, e } / { cve } / { purl } 로 */
function lineEntry(raw, cells) {
  let toks = cells.flatMap(c => String(c).trim().split(/\s+/)).map(t => t.replace(/^['"`(\[{]+|['"`)\]},;]+$/g, '')).filter(Boolean);
  for (const t of toks) {
    if (/^CVE-\d{4}-\d{4,}$/i.test(t)) return { raw, cve: t.toUpperCase() };
    if (/^pkg:/.test(t)) return { raw, purl: t };
  }
  const out = { raw, n: '', v: '', e: '' };
  if (toks.filter(t => !isVer(t)).length > 1) toks = toks.filter(t => { const e = !out.e && ecoFrom(t); if (e) { out.e = e; return false; } return true; });
  toks = toks.filter(t => !SKIP.test(t));
  const names = [], vers = [];
  for (const t of toks) {
    let m;
    if (/^[\w.\-]+:[\w.\-]+:\S+$/.test(t) && !t.includes('/')) { const p = t.split(':'); names.push(p[0] + ':' + p[1]); vers.push(p[2]); out.e ||= 'Maven'; continue; }
    if ((m = t.match(/^([^=<>~!]+?)(===?|>=|<=|~=|!=|>|<)(.+)$/))) { names.push(m[1]); vers.push(m[3]); continue; }
    if ((m = t.match(/^(@?[^@]+)@(.+)$/))) { names.push(m[1]); vers.push(m[2]); continue; }
    (isVer(t) ? vers : names).push(t);
  }
  if (!names.length) return null;
  let n = names[0].replace(/\[[^\]]*\]$/, '');
  if (names.length > 1 && /^[a-z][\w-]*(\.[\w-]+)+$/i.test(names[0]) && /^[\w.\-]+$/.test(names[1]) && (!out.e || out.e === 'Maven') && !names[0].includes(':')) { n = names[0] + ':' + names[1]; out.e ||= 'Maven'; }
  if (n.includes(':') && !n.includes('/') && !out.e) out.e = 'Maven';
  if (n.length > 214 || !/[a-z]/i.test(n)) return null;
  out.n = n; out.v = cleanVer(vers[0]);
  return out;
}

/* 텍스트 → 행(셀 배열) */
function textToRows(text) {
  const lines = text.split(/\r?\n/).map(l => l.replace(/^\s*(#|\/\/).*$/, '').replace(/\s+#\s.*$/, '')).filter(l => l.trim());
  const need = Math.max(1, Math.ceil(lines.length * 0.6));
  const delim = ['\t', ',', ';', '|'].find(d => lines.filter(l => l.includes(d)).length >= need && !(d === ',' && lines.some(l => /[<>=~]=?\s*\d[^,\s]*,/.test(l))));
  return delim ? lines.map(l => l.split(delim).map(c => c.trim().replace(/^"(.*)"$/, '$1'))) : lines.map(l => [l.trim()]);
}

/* 행 → 항목. 첫 15행 안에서 머리글(이름/버전/생태계/그룹/purl 열)을 찾으면 그 열을 씀 */
const HEAD = [
  ['purl', /purl/i], ['group', /group|그룹/i], ['ver', /version|^ver\b|버전|릴리[스즈]/i],
  ['eco', /ecosystem|생태계|^type$|유형|종류|language|언어|platform|플랫폼|manager|매니저|registry/i], ['cve', /^cve/i],
  ['name', /name|package|library|^lib|component|artifact|module|dependenc|패키지|라이브러리|이름|명칭|컴포넌트|모듈|구성\s*요소|오픈\s*소스|소프트웨어|제품/i]
];
function rowsToEntries(rows) {
  rows = rows.map(r => (r || []).map(c => String(c ?? '').trim())).filter(r => r.some(Boolean));
  let hi = -1, col = {};
  for (let i = 0; i < Math.min(rows.length, 15); i++) {
    const c = {};
    rows[i].forEach((x, j) => { if (!x || /\d+\.\d+/.test(x) || x.length > 40) return; for (const [k, re] of HEAD) if (c[k] == null && re.test(x)) { c[k] = j; break; } });
    if (c.purl != null || (c.name != null && (c.ver != null || c.eco != null || c.group != null))) { hi = i; col = c; break; }
  }
  const out = [];
  rows.forEach((r, i) => {
    if (i <= hi) return;
    const raw = r.filter(Boolean).join(' ');
    if (hi < 0) {
      if (i < 3 && !/\d/.test(raw) && r.some(x => HEAD[5][1].test(x) || HEAD[2][1].test(x))) return;
      const e = lineEntry(raw, r); if (e) out.push(e); return;
    }
    const get = k => col[k] != null ? r[col[k]] || '' : '';
    if (/^pkg:/.test(get('purl'))) { out.push({ raw, purl: get('purl') }); return; }
    const name = get('name'), ver = get('ver'), g = get('group'), eco = ecoFrom(get('eco'));
    if (!name) { if (/^CVE-\d{4}-\d+$/i.test(get('cve'))) out.push({ raw, cve: get('cve').toUpperCase() }); return; }
    let e;
    if (/\s/.test(name) && !/[@=:]/.test(name)) e = { raw, n: name, v: cleanVer(ver), e: '' };
    else e = lineEntry(raw, ver ? [name, ver] : [name]);
    if (!e) return;
    if (e.n && g && !e.n.includes(':')) { e.n = g + ':' + e.n; e.e = 'Maven'; }
    if (e.n && eco) e.e = eco;
    out.push(e);
  });
  return out;
}

/* lock / SBOM 파일 */
function parseManifest(name, text) {
  const out = [], low = name.toLowerCase();
  const add = (e, n, v) => { if (n && v) out.push({ raw: n + '@' + v, e, n, v: String(v).trim() }); };
  const addPurl = p => { if (p && /^pkg:/.test(p) && p.includes('@')) out.push({ raw: p, purl: p }); };
  if (/^\s*[{[]/.test(text)) {
    const d = JSON.parse(text);
    if (d.bomFormat === 'CycloneDX') { const walk = cs => (cs || []).forEach(c => { addPurl(c.purl); walk(c.components); }); walk(d.components); }
    else if (d.spdxVersion) { for (const p of d.packages || []) for (const r of p.externalRefs || []) if (r.referenceType === 'purl') addPurl(r.referenceLocator); }
    else if (d.lockfileVersion) {
      if (d.packages) for (const [k, v] of Object.entries(d.packages)) { if (k) add('npm', v.name || k.split('node_modules/').pop(), v.version); }
      else { const walk = deps => Object.entries(deps || {}).forEach(([n, v]) => { add('npm', n, v.version); walk(v.dependencies); }); walk(d.dependencies); }
    } else if (d.packages && Array.isArray(d.packages) && d.packages[0]?.name) { for (const p of d.packages) add('Packagist', p.name, p.version); }
    else if (d.require || d.dependencies || d.devDependencies) {
      const eco = d.require ? 'Packagist' : 'npm';
      for (const [n, v] of Object.entries({ ...d.require, ...d.dependencies, ...d.devDependencies })) { const m = String(v).match(/\d+\.\d+(\.\d+)?[\w.+-]*/); if (m && n !== 'php') add(eco, n, m[0]); }
    }
  } else if (low.endsWith('go.mod')) {
    for (const m of text.matchAll(/^\s*(?:require\s+)?([\w.\-~/]+\.[\w.\-~/]+)\s+(v[\w.+\-]+)/gm)) add('Go', m[1], m[2]);
  } else if (/(cargo|poetry|uv)\.lock$/.test(low)) {
    const eco = low.endsWith('cargo.lock') ? 'crates.io' : 'PyPI';
    for (const m of text.matchAll(/\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"/g)) add(eco, m[1], m[2]);
  } else if (low.endsWith('gemfile.lock')) {
    for (const m of text.matchAll(/^ {4}([A-Za-z0-9_.\-]+) \(([\d][^)]*)\)$/gm)) add('RubyGems', m[1], m[2]);
  } else if (low.endsWith('pom.xml') || /<project[\s>]/.test(text)) {
    const props = Object.fromEntries([...(text.match(/<properties>([\s\S]*?)<\/properties>/)?.[1] || '').matchAll(/<([\w.\-]+)>([^<]+)<\/\1>/g)].map(m => [m[1], m[2]]));
    for (const m of text.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
      const g = m[1].match(/<groupId>([^<]+)/)?.[1], a = m[1].match(/<artifactId>([^<]+)/)?.[1];
      let v = m[1].match(/<version>([^<]+)/)?.[1]; if (v) v = v.replace(/\$\{([^}]+)\}/g, (_, k) => props[k] || '');
      if (g && a && v && !v.includes('${')) add('Maven', g + ':' + a, v);
    }
  }
  return out;
}

/* SheetJS: 필요할 때만 불러옴 (공식 CDN 0.20.3, 무결성 검증) */
let xlsxP = null;
function loadXlsx() {
  return xlsxP ||= new Promise((ok, no) => {
    if (window.XLSX) return ok(window.XLSX);
    const s = document.createElement('script');
    s.src = 'https://cdn.sheetjs.com/xlsx-0.20.3/package/dist/xlsx.full.min.js';
    s.integrity = 'sha384-EnyY0/GSHQGSxSgMwaIPzSESbqoOLSexfnSMN2AP+39Ckmn92stwABZynq1JyzdT';
    s.crossOrigin = 'anonymous';
    s.onload = () => ok(window.XLSX);
    s.onerror = () => { xlsxP = null; no(new Error('엑셀 라이브러리를 불러오지 못했습니다 (네트워크 확인)')); };
    document.head.appendChild(s);
  });
}
async function readText(f) {
  const b = await f.arrayBuffer();
  try { return new TextDecoder('utf-8', { fatal: true }).decode(b); } catch { return new TextDecoder('euc-kr').decode(b); }
}
async function fileToEntries(f) {
  const low = f.name.toLowerCase();
  if (/\.(xlsx|xlsm|xlsb|xls|ods)$/.test(low)) {
    const X = await loadXlsx();
    const wb = X.read(await f.arrayBuffer(), { type: 'array' });
    return wb.SheetNames.flatMap(s => rowsToEntries(X.utils.sheet_to_json(wb.Sheets[s], { header: 1, raw: false, defval: '' })));
  }
  const text = await readText(f);
  if (/^\s*[{[]/.test(text) || /(go\.mod|\.lock|pom\.xml)$/.test(low) || /<project[\s>]/.test(text)) return parseManifest(f.name, text);
  const e = rowsToEntries(textToRows(text));
  if (/requirements[^/\\]*\.(txt|in)$/.test(low)) e.forEach(x => { if (x.n && !x.e) x.e = 'PyPI'; });
  return e;
}

/* deps.dev: 패키지·버전이 실제로 그 생태계에 있는지 확인 (생태계 자동 판별용) */
const DEPS_SYS = { npm: 'npm', PyPI: 'pypi', Maven: 'maven', Go: 'go', 'crates.io': 'cargo', NuGet: 'nuget', RubyGems: 'rubygems' };
const depsCache = new Map();
function depsHas(eco, n, v) {
  const sys = DEPS_SYS[eco]; if (!sys) return Promise.resolve(null);
  const k = [sys, n, v].join('|');
  if (!depsCache.has(k)) depsCache.set(k, getJson(`https://api.deps.dev/v3/systems/${sys}/packages/${enc(n)}` + (v ? '/versions/' + enc(v) : ''), {}, 15000).then(d => !!d).catch(() => null));
  return depsCache.get(k);
}
const osvCache = new Map();
const osvVulnC = id => { if (!osvCache.has(id)) osvCache.set(id, osvVuln(id).catch(() => null)); return osvCache.get(id); };
function pkgInfo(r) {
  if (r.purl) { const m = r.purl.match(/^pkg:([^/]+)\/(.+?)(?:@([^?#]+))?(?:[?#].*)?$/) || []; return { n: dec(m[2] || '').replace('/', m[1] === 'maven' ? ':' : '/'), v: dec(m[3] || ''), e: '' }; }
  return { n: r.n, v: r.v, e: r.eco };
}

const nameFor = (r, eco) => eco === 'Maven' && r.mvn ? r.mvn : r.n;
let lastBulk = null;
async function runBulk(title, entries, defEco) {
  navId++; const my = navId;
  if (location.hash !== '#r') history.pushState(null, '', '#r');
  const seen = new Map();
  for (const e of entries) { const k = e.cve || e.purl || [e.e, String(e.n || '').toLowerCase(), e.v].join('|'); if (!seen.has(k)) seen.set(k, e); }
  const rows = [...seen.values()].map(e => ({ ...e, eco: '', cands: [], hits: {}, status: '', note: '', keys: [] }));
  view.innerHTML = `<h1 style="overflow-wrap:anywhere">${esc(title)}</h1>` + loading(`${rows.length}개 항목의 생태계를 확인하는 중…`);
  try {
    /* 1) 후보 생태계 전부를 OSV에 한 번에 물어봄 */
    const qs = [];
    for (const r of rows) {
      if (r.cve) continue;
      if (r.purl) { qs.push({ r, eco: '', q: { package: { purl: r.purl } } }); continue; }
      if (!r.e && (NATIVE.has(r.n.toLowerCase()) || /\s/.test(r.n))) { r.native = true; continue; }
      r.cands = r.e ? [r.e] : defEco !== 'auto' && defEco !== 'nvd' ? [defEco] : autoEcos(r.n);
      r.mvn = mavenGuess(r.n);
      if (r.mvn && !r.e && !r.cands.includes('Maven')) r.cands = ['Maven', ...r.cands];
      for (const eco of r.cands) qs.push({ r, eco, q: { package: { name: nameFor(r, eco), ecosystem: eco }, ...(r.v ? { version: qv(eco, r.v) } : {}) } });
    }
    for (let i = 0; i < qs.length; i += 1000) {
      const ch = qs.slice(i, i + 1000);
      const d = await post(OSV + 'querybatch', { queries: ch.map(x => x.q) });
      (d?.results || []).forEach((res, j) => { const ids = (res.vulns || []).map(v => v.id); if (ids.length) ch[j].r.hits[ch[j].eco] = ids; });
      setProg(my, `OSV 조회 ${Math.min(i + 1000, qs.length)}/${qs.length}`);
    }
    if (my !== navId) return;
    /* 2) 생태계 결정: 하나만 걸리면 그것, 여럿이면 deps.dev + 목록의 다수 생태계, 안 걸리면 존재 여부 확인 */
    const vote = {};
    for (const r of rows) { const hk = Object.keys(r.hits); const e = r.e || (hk.length === 1 ? hk[0] : ''); if (e) vote[e] = (vote[e] || 0) + 1; }
    const byVote = a => [...a].sort((x, y) => (vote[y] || 0) - (vote[x] || 0));
    const amb = [], none = [];
    for (const r of rows) {
      if (r.cve) { r.eco = 'CVE'; continue; }
      if (r.purl) { r.eco = r.purl.slice(4).split('/')[0]; continue; }
      if (r.native) { r.status = 'unknown'; r.note = 'OS·서버 소프트웨어'; continue; }
      const hk = Object.keys(r.hits);
      if (hk.length === 1) r.eco = hk[0];
      else if (hk.length > 1) amb.push(r);
      else none.push(r);
    }
    setProg(my, '생태계 판별 중…');
    await pool(amb, 8, async r => {
      const hk = byVote(Object.keys(r.hits)), ex = [];
      for (const e of hk) if (await depsHas(e, nameFor(r, e), qv(e, r.v))) ex.push(e);
      r.eco = (ex.length ? ex : hk)[0];
      if (ex.length !== 1) r.note = `생태계 추정: ${hk.join(', ')}에 같은 이름이 있음`;
    });
    await pool(none, 8, async r => {
      let unsure = false;
      for (const e of byVote(r.cands)) {
        const has = await depsHas(e, nameFor(r, e), '');
        if (has) { r.eco = e; break; }
        if (has == null) unsure = true;
      }
      if (!r.eco && r.cands.length === 1 && unsure) r.eco = r.cands[0];
      if (!r.eco) { r.status = 'unknown'; return; }
      if (r.v && (await depsHas(r.eco, nameFor(r, r.eco), qv(r.eco, r.v))) === false) r.note = '레지스트리에 이 버전이 없음 (버전 표기 확인)';
    }, (d, n) => setProg(my, `패키지 존재 확인 ${d}/${n}`));
    for (const r of rows) {
      if (r.eco === 'Maven' && r.mvn) { r.n = r.mvn; r.note = r.note || 'groupId 자동 추정: ' + r.mvn.split(':')[0]; }
      if (r.status === 'unknown' && (r.e === 'Maven' || defEco === 'Maven') && !r.n.includes(':')) r.note = 'Maven은 groupId:artifactId 형식으로 넣어 주세요';
    }
    if (NAT?.mavenGroup) {
      /* 어디에도 없거나, 다른 생태계에 같은 이름이 있지만 그 버전이 없는 경우(예: caffeine 2.8.0 → npm에는 없는 버전) */
      const noVer = r => r.v && (r.note || '').startsWith('레지스트리에 이 버전이 없음');
      const cand = rows.filter(r => (r.status === 'unknown' || noVer(r)) && !r.e && !r.native && r.n && !/[:/\s]/.test(r.n) && !cpeKnown(r.n));
      await pool(cand, 4, async r => {
        const ga = await NAT.mavenGroup(r.n, r.v); if (!ga) return;
        const vs = await osvQuery({ package: { name: ga, ecosystem: 'Maven' }, ...(r.v ? { version: r.v } : {}) });
        r.eco = 'Maven'; r.n = ga; r.status = ''; r.hits = { Maven: vs.map(v => v.id) };
        r.note = 'groupId Maven Central 검색으로 추정: ' + ga.split(':')[0];
      }, (d, n) => setProg(my, `Maven Central 검색 ${d}/${n}`));
    }
    if (my !== navId) return;
    /* 3) 취약점 상세 */
    const owners = new Map();
    for (const r of rows) for (const id of (r.hits[r.purl ? '' : r.eco] || [])) { if (!owners.has(id)) owners.set(id, []); owners.get(id).push(r); }
    const map = new Map(), kevP = loadKev().catch(() => null);
    await pool([...owners.keys()], 10, async id => {
      const v = await osvVulnC(id); if (!v) return;
      for (const r of owners.get(id)) { const info = pkgInfo(r); r.label = labelOf(info); const it = addOsv(map, v, info); if (!r.keys.includes(it.key)) r.keys.push(it.key); }
    }, (d, n) => setProg(my, `취약점 상세 ${d}/${n}`));
    for (const r of rows.filter(r => r.cve)) {
      const v = await osvVulnC(r.cve);
      if (v) addOsv(map, v, null);
      if (!map.has(r.cve)) map.set(r.cve, { key: r.cve, cve: r.cve, ids: [r.cve], summary: '', scores: [], ghsaSev: '', pkgs: [], ecos: new Set() });
      r.keys = [r.cve]; r.n = r.cve; r.label = '';
    }
    /* 4) 패키지 저장소에 없는 항목(OS·서버 소프트웨어 등): NVD 제품(CPE) 기준으로 버전 범위 비교 */
    const unk = rows.filter(r => r.status === 'unknown' && r.n);
    for (let k = 0; k < unk.length; k++) {
      const r = unk[k];
      if (my !== navId) return;
      setProg(my, `NVD 제품 정보로 조회 ${k + 1}/${unk.length}: ${r.n} (API 키가 없으면 항목마다 10초 안팎 걸립니다)`);
      try {
        const vps = await findCpe(r.n);
        if (!vps.length) { r.note = 'NVD 제품 사전에서도 찾지 못함'; continue; }
        const { list } = await nvdByCpe(vps, r.v);
        const info = { n: r.n, v: r.v };
        r.label = labelOf(info); r.eco = 'NVD'; r.status = ''; r.cpe = vps;
        r.note = 'NVD 제품 ' + vps.join(', ') + ' 기준 (버전 범위 비교)';
        for (const x of list) { const it = addNvd(map, x.c, info, x.fix); if (!r.keys.includes(it.key)) r.keys.push(it.key); }
      } catch (e) { r.note = 'NVD 조회 실패: ' + e.message; }
    }
    for (const r of rows) {
      if (r.purl && !r.n) { const i = pkgInfo(r); r.n = i.n || r.purl; r.v = i.v; }
      if (!r.label) r.label = r.cve ? '' : labelOf(pkgInfo(r));
    }
    const items = [...map.values()];
    setProg(my, 'KEV·EPSS 확인 중…');
    await Promise.allSettled([kevP, loadEpss(items.filter(i => i.cve).map(i => i.cve))]);
    await pool(items.filter(i => i.cve && !(i.nvd && items.length > 300)), 12, async it => { it.rec = await loadCveRec(it.cve); }, (d, n) => setProg(my, `CVE.org·CISA 점수 ${d}/${n}`));
    if (my !== navId) return;
    items.forEach(assess);
    lastBulk = { title, rows, M: map, at: new Date() };
    if (NAT?.beforeResults) { try { await NAT.beforeResults(); } catch {} if (my !== navId) return; }
    renderBulk(navId);
  } catch (e) { if (my === navId) view.insertAdjacentHTML('beforeend', `<p class="err">점검 실패: ${esc(e.message)}</p>`); }
}

function rowSum(r, M) {
  const its = r.keys.map(k => M.get(k)).filter(Boolean);
  const c = [0, 0, 0, 0]; its.forEach(i => c[i.p]++);
  const mine = i => i.pkgs.find(p => p.label === r.label);
  const fixes = its.map(i => mine(i)?.fix).filter(Boolean).sort(cmpVer);
  return {
    its, c, worst: its.length ? Math.min(...its.map(i => i.p)) : null,
    kev: its.filter(i => i.kev).length, epss: Math.max(0, ...its.map(i => i.epss?.e || 0)), cvss: Math.max(0, ...its.map(i => i.best?.score || 0)),
    fix: fixes.length ? fixes[fixes.length - 1] : '', nofix: r.cve ? 0 : its.filter(i => !mine(i)?.fix).length
  };
}
const rank = r => r.s.worst != null ? r.s.worst : r.status === 'unknown' ? 4 : 5;
const stTxt = r => r.s.worst != null ? PRI[r.s.worst].k : r.status === 'unknown' ? '확인 불가' : '안전';
const stCol = r => r.s.worst != null ? PRI[r.s.worst].c : r.status === 'unknown' ? 'var(--brown)' : '#2f855a';
const rowHref = r => r.cve ? '#v/' + enc(r.cve) : r.purl ? '#purl/' + enc(r.purl) : r.status === 'unknown' || r.eco === 'NVD' ? `#p/auto/${enc(r.n)}/${enc(r.v)}` : `#p/${enc(r.eco)}/${enc(r.n)}/${enc(r.v)}`;

function renderBulk(my) {
  const { title, rows, M } = lastBulk;
  rows.forEach(r => { r.s = rowSum(r, M); });
  rows.sort((a, b) => rank(a) - rank(b) || b.s.its.length - a.s.its.length || String(a.n || a.raw || '').localeCompare(String(b.n || b.raw || '')));
  const groups = { all: rows, vuln: rows.filter(r => r.s.its.length), unknown: rows.filter(r => r.status === 'unknown'), safe: rows.filter(r => !r.s.its.length && r.status !== 'unknown') };
  const items = sortItems([...M.values()]);
  let tab = 'lib', flt = groups.vuln.length ? 'vuln' : 'all';
  view.innerHTML = `
    <h1 style="overflow-wrap:anywhere">${esc(title)}</h1>
    <p class="mute">항목 ${rows.length}개 · 취약 ${groups.vuln.length}개 · 취약점 ${M.size}건${groups.unknown.length ? ` · 확인 불가 ${groups.unknown.length}개` : ''}</p>
    ${summaryBar(items, null).replace(/<button /g, '<button disabled ')}
    <div class="chips"><button class="primary" id="xlsx">엑셀 다운로드</button><button class="chip" id="csv">CSV 복사</button><a class="chip" style="border:1px solid var(--line);text-decoration:none" href="#b">새 목록</a></div>
    <div class="seg" role="tablist">
      <button role="tab" data-tab="lib" aria-selected="true">라이브러리별</button><button role="tab" data-tab="vul" aria-selected="false">취약점별 ${items.length}</button>
    </div>
    <div class="chips" id="flt"></div>
    <div id="bt"></div>
    <p class="hint">일괄 점검에는 NVD 점수를 넣지 않았습니다(호출 제한 때문). 항목을 누르면 NVD를 포함한 상세 정보를 볼 수 있습니다. SQLite·OpenSSL처럼 패키지 저장소에 없는 소프트웨어는 NVD 제품 정보(CPE)의 버전 범위로 판정합니다. "확인 불가"는 어디에서도 찾지 못한 이름입니다.</p>`;
  const F = [['all', '전체'], ['vuln', '취약'], ['unknown', '확인 불가'], ['safe', '안전']];
  const draw = () => {
    if (my !== navId) return;
    $('#flt').hidden = tab !== 'lib';
    $('#flt').innerHTML = F.map(([k, l]) => `<button class="chip" data-flt="${k}" aria-pressed="${flt === k}">${l} ${groups[k].length}</button>`).join('');
    view.querySelectorAll('[data-tab]').forEach(b => b.setAttribute('aria-selected', b.dataset.tab === tab));
    if (tab === 'vul') { $('#bt').innerHTML = items.length ? `<ul class="list">${items.map(it => card(it, true)).join('')}</ul>` : '<p class="mute">발견된 취약점이 없습니다.</p>'; return; }
    const list = groups[flt];
    $('#bt').innerHTML = list.length ? `<table class="stack lib"><thead><tr><th>상태</th><th>라이브러리</th><th>취약점</th><th>위험 지표</th><th>권장 버전</th></tr></thead><tbody>
      ${list.map(r => `<tr>
        <td><span class="pri" style="--c:${stCol(r)}">${esc(stTxt(r))}</span></td>
        <td><a href="${rowHref(r)}"><b>${esc(r.n || r.raw)}</b></a> ${esc(r.v)}<br><span class="tag">${esc(r.eco || '생태계 미확인')}</span>${r.note ? `<br><span class="hint">${esc(r.note)}</span>` : ''}</td>
        <td>${r.s.its.length ? `${r.s.c[0] ? `<b style="color:var(--p0)">긴급 ${r.s.c[0]}</b> ` : ''}${r.s.c[1] ? `<b style="color:var(--p1)">높음 ${r.s.c[1]}</b> ` : ''}${r.s.c[2] + r.s.c[3] ? `그 외 ${r.s.c[2] + r.s.c[3]}` : ''}` : r.status === 'unknown' ? '<span class="mute">NVD에서 찾기 →</span>' : '<span class="mute">알려진 취약점 없음</span>'}</td>
        <td>${r.s.its.length ? `${r.s.kev ? `<span class="tag kev">KEV ${r.s.kev}</span> ` : ''}EPSS ${pct(r.s.epss)} · CVSS ${r.s.cvss || '-'}` : ''}</td>
        <td>${r.s.fix ? `<b>${esc(r.s.fix)}</b>${r.s.nofix ? `<br><span class="hint">수정 없음 ${r.s.nofix}건</span>` : ''}` : r.s.its.length && !r.cve ? '<span class="hint">수정 버전 없음</span>' : ''}</td>
      </tr>`).join('')}</tbody></table>` : '<p class="mute">해당 항목이 없습니다.</p>';
  };
  view.addEventListener('click', bulkClick);
  function bulkClick(e) {
    if (my !== navId) { view.removeEventListener('click', bulkClick); return; }
    const t = e.target.closest('[data-tab],[data-flt],#xlsx,#csv'); if (!t) return;
    if (t.dataset.tab) { tab = t.dataset.tab; draw(); }
    else if (t.dataset.flt) { flt = t.dataset.flt; draw(); }
    else if (t.id === 'xlsx') exportXlsx(t);
    else if (t.id === 'csv') copyCsv(t);
  }
  draw();
}

/* 내보내기 표 */
function scoreBy(it, re) { const s = allScores(it).find(x => re.test(x.src) && x.score != null && x.ver !== '2.0'); return s ? s.score : ''; }
function exportTables() {
  const { rows, M } = lastBulk;
  const lib = [['상태', '라이브러리', '입력 버전', '생태계', '긴급', '높음', '보통', '낮음', 'KEV 등재 수', '최대 EPSS', '최고 CVSS', '권장 버전', '수정 버전 없음', '취약점 ID', '비고', '입력 원문']];
  const vul = [['우선순위', '취약점 ID', '관련 ID', '라이브러리', '버전', '생태계', '수정 버전', 'KEV', 'KEV 등재일', 'KEV 조치 기한', '랜섬웨어', 'EPSS', 'EPSS 백분위', '최고 CVSS', 'CNA CVSS', 'CISA ADP CVSS', 'OSV·GHSA CVSS', '점수 불일치', 'SSVC 악용', '판정 근거', '요약', '링크']];
  for (const r of rows) {
    const s = r.s;
    lib.push([stTxt(r), r.n || r.raw, r.v, r.eco, s.c[0], s.c[1], s.c[2], s.c[3], s.kev, s.its.length ? s.epss : '', s.cvss || '', s.fix, s.nofix || '', s.its.map(i => i.key).join(', '), r.note, r.raw]);
    for (const it of sortItems([...s.its])) {
      const k = it.kev, p = it.pkgs.find(x => x.label === r.label);
      vul.push([PRI[it.p].k, it.key, it.ids.filter(x => x !== it.key).join(', '), r.n, r.v, r.eco, p?.fix || '', k ? 'Y' : '', k?.[0] || '', k?.[1] || '', k?.[2] === 'Known' ? 'Y' : '',
        it.epss ? it.epss.e : '', it.epss ? it.epss.p : '', it.best?.score ?? '', scoreBy(it, /^CNA/), scoreBy(it, /^CISA/), scoreBy(it, /^OSV/), it.mis ? 'Y' : '',
        it.rec?.ssvc?.Exploitation || '', it.reasons.join(' / '), it.summary || it.rec?.title || '', it.cve ? 'https://nvd.nist.gov/vuln/detail/' + it.cve : 'https://osv.dev/vulnerability/' + it.key]);
    }
  }
  return { lib, vul };
}
async function exportXlsx(btn) {
  const old = btn.textContent; btn.textContent = '만드는 중…'; btn.disabled = true;
  try {
    const X = await loadXlsx();
    const { lib, vul } = exportTables(), { title, at } = lastBulk;
    const mk = (aoa, w) => {
      const ws = X.utils.aoa_to_sheet(aoa);
      ws['!cols'] = w.map(wch => ({ wch }));
      if (aoa.length > 1) ws['!autofilter'] = { ref: X.utils.encode_range({ s: { c: 0, r: 0 }, e: { c: aoa[0].length - 1, r: aoa.length - 1 } }) };
      ws['!freeze'] = { xSplit: 0, ySplit: 1 };
      return ws;
    };
    const wsL = mk(lib, [9, 40, 12, 10, 6, 6, 6, 6, 9, 9, 9, 14, 9, 40, 30, 30]);
    const wsV = mk(vul, [8, 18, 24, 34, 12, 10, 14, 5, 11, 11, 8, 8, 10, 9, 9, 10, 11, 9, 10, 40, 60, 44]);
    for (let i = 1; i < lib.length; i++) { const c = wsL[X.utils.encode_cell({ r: i, c: 9 })]; if (c && c.t === 'n') c.z = '0.0%'; }
    for (let i = 1; i < vul.length; i++) {
      for (const col of [11, 12]) { const c = wsV[X.utils.encode_cell({ r: i, c: col })]; if (c && c.t === 'n') c.z = '0.0%'; }
      const id = wsV[X.utils.encode_cell({ r: i, c: 1 })], ln = vul[i][21];
      if (id) id.l = { Target: ln };
    }
    const info = [['VulnLens 점검 결과'], [], ['제목', title], ['점검 시각', at.toLocaleString('ko-KR')], ['KEV 카탈로그', kevMeta?.ver || ''], [],
      ['우선순위', '기준'], ['긴급', `CISA KEV 등재, EPSS ≥ ${cfg.tCrit}, 또는 SSVC 실제 악용(active)`], ['높음', `CVSS ≥ 9.0, EPSS ≥ ${cfg.tHigh}, 또는 SSVC PoC 공개+자동화 가능`],
      ['보통', 'CVSS 7.0~8.9'], ['낮음', '그 외'], [], ['CVSS', '여러 출처(CNA, CISA ADP, OSV·GHSA) 중 가장 높은 점수. NVD 점수는 앱 상세 화면에서 확인'],
      ['데이터', 'OSV.dev, CVE.org(cvelistV5), CISA KEV, CISA Vulnrichment, FIRST EPSS, deps.dev'], ['주의', '판단 보조 자료입니다. 조치 전에 원문을 확인하세요.']];
    const wsI = X.utils.aoa_to_sheet(info); wsI['!cols'] = [{ wch: 14 }, { wch: 90 }];
    const wb = X.utils.book_new();
    X.utils.book_append_sheet(wb, wsL, '라이브러리별');
    X.utils.book_append_sheet(wb, wsV, '취약점별');
    X.utils.book_append_sheet(wb, wsI, '기준');
    const d = at, p = n => String(n).padStart(2, '0');
    const fname = `VulnLens_${title.replace(/\.[^.]+$/, '').replace(/[\\/:*?"<>|\s]+/g, '_').slice(0, 40)}_${d.getFullYear()}${p(d.getMonth() + 1)}${p(d.getDate())}_${p(d.getHours())}${p(d.getMinutes())}.xlsx`;
    if (NAT?.saveFile) btn.textContent = await NAT.saveFile(fname, X.write(wb, { type: 'base64', bookType: 'xlsx', compression: true }), 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet') || '저장됨';
    else { X.writeFile(wb, fname, { compression: true }); btn.textContent = '다운로드됨'; }
  } catch (e) { btn.textContent = '실패: ' + e.message; }
  finally { btn.disabled = false; setTimeout(() => { btn.textContent = old; }, 2500); }
}
async function copyCsv(btn) {
  const { vul } = exportTables();
  const q = s => '"' + String(s ?? '').replace(/"/g, '""') + '"';
  try { await navigator.clipboard.writeText(vul.map(r => r.map(q).join(',')).join('\n')); btn.textContent = '복사됨'; }
  catch { btn.textContent = '복사 실패'; }
}

/* 입력 화면 */
const BULK_EX = `lodash 4.17.20
requests==2.19.0
org.apache.logging.log4j:log4j-core:2.14.1
express@4.17.1
com.fasterxml.jackson.core	jackson-databind	2.9.10
golang.org/x/net v0.10.0
openssl 3.0.2
CVE-2024-3094`;
function showBulkInput() {
  view.innerHTML = `
    <h1>목록 한꺼번에 점검</h1>
    <p class="mute">라이브러리 이름을 붙여 넣거나 엑셀을 올리면 생태계를 알아서 찾아서 표로 정리합니다. 결과는 엑셀로 내려받을 수 있습니다.</p>
    <label for="bulkTxt" class="sr">라이브러리 목록</label>
    <textarea id="bulkTxt" rows="9" spellcheck="false" placeholder="한 줄에 하나씩 넣으세요. 예) lodash 4.17.20 · requests==2.19.0 · 엑셀에서 복사한 표"></textarea>
    <div class="row" style="margin-top:8px"><button class="primary" id="bulkGo" style="flex:1">점검 시작</button>
      <label class="file">엑셀·파일 올리기<input id="bulkFile" type="file" accept=".xlsx,.xls,.xlsm,.xlsb,.ods,.csv,.tsv,.txt,.json,.xml,.lock,.mod,.cdx,.spdx,.in"></label></div>
    <div class="chips"><button class="chip" id="bulkEx">예시 넣기</button><button class="chip" id="bulkClr">지우기</button></div>
    <div id="bulkPrev"></div>
    <details class="box"><summary><b>지원하는 입력</b></summary>
      <ul class="reasons">
        <li>한 줄에 하나: <code>이름 버전</code>, <code>이름@버전</code>, <code>이름==버전</code>, <code>group:artifact:version</code>, purl, CVE-ID</li>
        <li>엑셀에서 복사한 표(탭 구분)나 CSV. "이름·라이브러리·패키지", "버전", "생태계·언어", "groupId" 같은 머리글을 알아서 찾습니다</li>
        <li>파일: 엑셀(.xlsx/.xls), CSV, 텍스트, CycloneDX·SPDX, package-lock.json, package.json, composer.json, requirements.txt, go.mod, Cargo.lock, poetry.lock, Gemfile.lock, pom.xml</li>
        <li>생태계를 적지 않으면 OSV와 deps.dev로 실제로 있는 곳을 찾습니다. 위쪽 선택 상자에서 생태계를 고르면 그 생태계로만 조회합니다</li>
      </ul></details>`;
  const ta = $('#bulkTxt');
  ta.value = store.get('bulkDraft', '');
  let tm;
  const preview = () => {
    store.set('bulkDraft', ta.value);
    const en = rowsToEntries(textToRows(ta.value));
    $('#bulkPrev').innerHTML = ta.value.trim() ? `<p class="hint">인식된 항목 ${en.length}개${en.length > 8 ? ' (앞 8개 미리 보기)' : ''}</p>
      ${en.length ? `<table class="stack"><thead><tr><th>이름</th><th>버전</th><th>생태계</th></tr></thead><tbody>${en.slice(0, 8).map(e => `<tr><td>${esc(e.cve || e.purl || e.n)}</td><td>${esc(e.v || (e.cve || e.purl ? '' : '미지정'))}</td><td>${esc(e.cve ? 'CVE' : e.purl ? 'purl' : e.e || '자동')}</td></tr>`).join('')}</tbody></table>` : ''}` : '';
  };
  ta.addEventListener('input', () => { clearTimeout(tm); tm = setTimeout(preview, 250); });
  preview();
  $('#bulkEx').onclick = () => { ta.value = BULK_EX; preview(); };
  $('#bulkClr').onclick = () => { ta.value = ''; preview(); ta.focus(); };
  $('#bulkGo').onclick = () => {
    const en = rowsToEntries(textToRows(ta.value));
    if (!en.length) { $('#bulkPrev').innerHTML = '<p class="err">인식된 항목이 없습니다. 한 줄에 라이브러리 하나씩 넣어 주세요.</p>'; return; }
    runBulk('붙여 넣은 목록', en, $('#eco').value);
  };
  $('#bulkFile').addEventListener('change', e => { const f = e.target.files[0]; if (f) runFileBulk(f); e.target.value = ''; });
  ta.addEventListener('dragover', e => e.preventDefault());
  ta.addEventListener('drop', e => { const f = e.dataTransfer.files[0]; if (f) { e.preventDefault(); runFileBulk(f); } });
}
async function runFileBulk(f) {
  navId++; const my = navId;
  view.innerHTML = `<h1 style="overflow-wrap:anywhere">${esc(f.name)}</h1>` + loading('파일을 읽는 중…');
  try {
    const en = await fileToEntries(f);
    if (my !== navId) return;
    if (!en.length) { view.innerHTML = `<h1 style="overflow-wrap:anywhere">${esc(f.name)}</h1><div class="box">라이브러리 목록을 찾지 못했습니다.<p class="hint">엑셀이라면 첫 행에 "라이브러리명", "버전" 같은 머리글을 두거나, 첫 열에 이름, 둘째 열에 버전을 넣어 주세요.</p><a href="#b"><button>돌아가기</button></a></div>`; return; }
    runBulk(f.name, en, $('#eco').value);
  } catch (e) { if (my === navId) view.insertAdjacentHTML('beforeend', `<p class="err">파일을 읽지 못했습니다: ${esc(e.message)}</p>`); }
}

/* ---------- 검색 입력 ---------- */
function parseInput(s) {
  s = s.trim();
  if (/^CVE-\d{4}-\d{4,}$/i.test(s)) return '#v/' + s.toUpperCase();
  if (/^(GHSA|PYSEC|GO|RUSTSEC|OSV|MAL|DSA|DLA|USN|UBUNTU|DEBIAN|ALSA|ALBA|RLSA|RHSA|RXSA|BIT|CGA|CURL|PSF|SUSE|openSUSE|MGASA|HSEC|GSD|ECHO|MINI)-\S+$/i.test(s)) return '#v/' + enc(s);
  if (s.startsWith('pkg:')) return '#purl/' + enc(s);
  let n = s, v = '';
  if (s.includes('==')) [n, v] = s.split('==');
  else if (/\s/.test(s)) { const a = s.split(/\s+/); v = a.pop(); n = a.join(' '); if (!/\d/.test(v)) { n = s; v = ''; } }
  else { const i = s.lastIndexOf('@'); if (i > 0) { n = s.slice(0, i); v = s.slice(i + 1); } }
  const eco = $('#eco').value;
  return `#p/${enc(eco)}/${enc(n.trim())}/${enc(v.trim())}`;
}
$('#search').addEventListener('submit', e => {
  e.preventDefault();
  const s = $('#q').value; if (!s.trim()) return;
  const h = parseInput(s);
  $('#q').blur();
  if (location.hash === h) route(); else location.hash = h;
});
$('#eco').addEventListener('change', () => store.set('eco', $('#eco').value));

/* ---------- 설정 ---------- */
const dlg = $('#settings');
$('#btnSettings').onclick = () => { $('#nvdKey').value = cfg.nvdKey; $('#tCrit').value = cfg.tCrit; $('#tHigh').value = cfg.tHigh; try { NAT?.onSettings?.($('#natSet')); } catch {} dlg.showModal(); };
$('#setForm').addEventListener('submit', () => {
  cfg.nvdKey = $('#nvdKey').value.trim();
  cfg.tCrit = Math.min(1, Math.max(0, +$('#tCrit').value || 0.5));
  cfg.tHigh = Math.min(cfg.tCrit, Math.max(0, +$('#tHigh').value || 0.1));
  store.set('cfg', cfg); route();
});
$('#clearCache').onclick = e => { store.del('kev'); kevMap = null; epssCache.clear(); cveCache.clear(); e.target.textContent = '비웠습니다'; };

/* ---------- 라우터 ---------- */
function route() {
  navId++;
  const h = location.hash.slice(1), [r, ...rest] = h.split('/');
  if (r === 'v') { $('#q').value = dec(rest.join('/')); showVuln(dec(rest.join('/'))); }
  else if (r === 'p') { const [e, n, v] = rest.map(dec); $('#q').value = n + (v ? ' ' + v : ''); if (ECOS.some(x => x[0] === e)) $('#eco').value = e; showPkg(e, n, v); }
  else if (r === 'purl') { $('#q').value = dec(rest.join('/')); showPurl(dec(rest.join('/'))); }
  else if (r === 'nvd') { $('#q').value = dec(rest.join('/')); showNvd(dec(rest.join('/'))); }
  else if (r === 'w') showWatch();
  else if (r === 'b') showBulkInput();
  else if (r === 'r') lastBulk ? renderBulk(navId) : showBulkInput();
  else showHome();
  window.scrollTo(0, 0);
  try { NAT?.onRoute?.(r || 'home'); } catch {}
}
addEventListener('hashchange', route);
window.VL = { route, runFileBulk, autoEcos, qv, parseInput };
route();

if (!NAT && 'serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
  navigator.serviceWorker.register('sw.js', { updateViaCache: 'none' }).then(reg => reg.update()).catch(() => {});
  // 새 버전이 설치되어 이 페이지를 넘겨받으면 한 번만 새로고침
  let hadCtrl = !!navigator.serviceWorker.controller, reloaded = false;
  navigator.serviceWorker.addEventListener('controllerchange', () => { if (hadCtrl && !reloaded) { reloaded = true; location.reload(); } hadCtrl = true; });
}
}
