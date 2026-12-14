{
'use strict';
/* ---------- 기본 도구 ---------- */
const $ = s => document.querySelector(s);
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const enc = encodeURIComponent, dec = s => { try { return decodeURIComponent(s || ''); } catch { return s || ''; } };
const view = $('#view');
const store = {
  get(k, d) { try { const v = localStorage.getItem('vl.' + k); return v == null ? d : JSON.parse(v); } catch { return d; } },
  set(k, v) { try { localStorage.setItem('vl.' + k, JSON.stringify(v)); } catch {} },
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
  ['nvd', 'NVD 키워드 (OpenSSL·nginx 등 기타 제품)']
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
async function nvdGet(url) {
  if (cfg.nvdKey) { try { return await getJson(url, { headers: { apiKey: cfg.nvdKey } }); } catch {} }
  return getJson(url);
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
  const A = String(a).replace(/^v/, '').split(/[.\-+_:~]/), B = String(b).replace(/^v/, '').split(/[.\-+_:~]/);
  for (let i = 0; i < Math.max(A.length, B.length); i++) {
    const x = A[i] ?? '0', y = B[i] ?? '0', nx = /^\d+$/.test(x), ny = /^\d+$/.test(y);
    if (nx && ny) { const d = +x - +y; if (d) return d; }
    else if (nx !== ny) return nx ? 1 : -1;
    else if (x !== y) return x < y ? -1 : 1;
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
  const cves = items.filter(it => it.cve);
  if (!cves.length) return;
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
  if (eco === 'nvd') return showNvd(name + (ver ? ' ' + ver : ''));
  const ecos = eco === 'auto' ? autoEcos(name) : [eco];
  addRecent(name + (ver ? ' ' + ver : ''), location.hash);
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

/* ---------- 파일 점검 (SBOM / lock 파일) ---------- */
function parseFile(name, text) {
  const out = [], low = name.toLowerCase();
  const add = (e, n, v) => { if (n && v) out.push({ e, n, v: String(v).trim() }); };
  const addPurl = p => { if (p && /^pkg:/.test(p) && p.includes('@')) out.push({ purl: p }); };
  if (/\.json$|\.cdx$|\.spdx$/.test(low) || /^\s*\{/.test(text)) {
    const d = JSON.parse(text);
    if (d.bomFormat === 'CycloneDX') {
      const walk = cs => (cs || []).forEach(c => { addPurl(c.purl); walk(c.components); }); walk(d.components);
    } else if (d.spdxVersion) {
      for (const p of d.packages || []) for (const r of p.externalRefs || []) if (r.referenceType === 'purl') addPurl(r.referenceLocator);
    } else if (d.lockfileVersion) {
      if (d.packages) for (const [k, v] of Object.entries(d.packages)) { if (!k) continue; add('npm', v.name || k.split('node_modules/').pop(), v.version); }
      else { const walk = deps => Object.entries(deps || {}).forEach(([n, v]) => { add('npm', n, v.version); walk(v.dependencies); }); walk(d.dependencies); }
    } else if (d.dependencies || d.devDependencies) {
      for (const [n, v] of Object.entries({ ...d.dependencies, ...d.devDependencies })) { const m = String(v).match(/\d+\.\d+(\.\d+)?[\w.+-]*/); if (m) add('npm', n, m[0]); }
    }
  } else if (low.endsWith('go.mod')) {
    for (const m of text.matchAll(/^\s*(?:require\s+)?([\w.\-~/]+\.[\w.\-~/]+)\s+(v[\w.+\-]+)/gm)) add('Go', m[1], m[2]);
  } else if (low.endsWith('cargo.lock') || low.endsWith('poetry.lock') || low.endsWith('uv.lock')) {
    const eco = low.endsWith('cargo.lock') ? 'crates.io' : 'PyPI';
    for (const m of text.matchAll(/\[\[package\]\]\s*\nname\s*=\s*"([^"]+)"\s*\nversion\s*=\s*"([^"]+)"/g)) add(eco, m[1], m[2]);
  } else if (low.endsWith('gemfile.lock')) {
    for (const m of text.matchAll(/^ {4}([A-Za-z0-9_.\-]+) \(([\d][^)]*)\)$/gm)) add('RubyGems', m[1], m[2]);
  } else if (low.endsWith('.xml')) {
    const props = Object.fromEntries([...(text.match(/<properties>([\s\S]*?)<\/properties>/)?.[1] || '').matchAll(/<([\w.\-]+)>([^<]+)<\/\1>/g)].map(m => [m[1], m[2]]));
    for (const m of text.matchAll(/<dependency>([\s\S]*?)<\/dependency>/g)) {
      const g = m[1].match(/<groupId>([^<]+)/)?.[1], a = m[1].match(/<artifactId>([^<]+)/)?.[1];
      let v = m[1].match(/<version>([^<]+)/)?.[1]; if (v) v = v.replace(/\$\{([^}]+)\}/g, (_, k) => props[k] || '');
      if (g && a && v && !v.includes('${')) add('Maven', g + ':' + a, v);
    }
  } else {
    for (const line of text.split(/\r?\n/)) {
      const m = line.replace(/#.*/, '').match(/^\s*([A-Za-z0-9_.\-]+)(?:\[[^\]]*\])?\s*==\s*([^\s;,]+)/); if (m) add('PyPI', m[1], m[2]);
    }
  }
  const seen = new Set();
  return out.filter(x => { const k = x.purl || x.e + x.n + x.v; if (seen.has(k)) return false; seen.add(k); return true; });
}
let lastFile = null;
async function runFile(f) {
  navId++; const my = navId;
  if (location.hash !== '#f') history.pushState(null, '', '#f');
  view.innerHTML = `<h1>${esc(f.name)}</h1>` + loading('파일 분석 중…');
  let deps;
  try { deps = parseFile(f.name, await f.text()); } catch (e) { view.innerHTML += `<p class="err">파일을 읽지 못했습니다: ${esc(e.message)}</p>`; return; }
  if (!deps.length) { view.innerHTML = `<h1>${esc(f.name)}</h1><div class="box">버전이 고정된 의존성을 찾지 못했습니다.<p class="hint">지원: CycloneDX·SPDX JSON, package-lock.json, package.json, requirements.txt, go.mod, Cargo.lock, poetry.lock, Gemfile.lock, pom.xml</p></div>`; return; }
  setProg(my, `의존성 ${deps.length}개를 OSV에서 조회 중…`);
  try {
    const ids = new Map();
    for (let i = 0; i < deps.length; i += 500) {
      const chunk = deps.slice(i, i + 500);
      const d = await post(OSV + 'querybatch', { queries: chunk.map(x => x.purl ? { package: { purl: x.purl } } : { package: { name: x.n, ecosystem: x.e }, version: x.v }) });
      (d?.results || []).forEach((r, j) => (r.vulns || []).forEach(v => { if (!ids.has(v.id)) ids.set(v.id, []); ids.get(v.id).push(chunk[j]); }));
    }
    const map = new Map(), list = [...ids.keys()];
    const kevP = loadKev().catch(() => null);
    await pool(list, 10, async vid => {
      const v = await osvVuln(vid); if (!v) return;
      for (const dp of ids.get(vid)) {
        let info = dp;
        if (dp.purl) { const m = dp.purl.match(/^pkg:([^/]+)\/(.+?)@([^?#]+)/); info = { n: dec(m?.[2] || '').replace('/', m?.[1] === 'maven' ? ':' : '/'), v: dec(m?.[3] || ''), e: '' }; }
        addOsv(map, v, info);
      }
    }, (d, n) => setProg(my, `취약점 상세 ${d}/${n}`));
    const items = [...map.values()];
    await Promise.allSettled([kevP, loadEpss(items.filter(i => i.cve).map(i => i.cve))]);
    if (my !== navId) return;
    lastFile = { name: f.name, deps: deps.length, items };
    renderFile(my);
  } catch (e) { if (my === navId) view.innerHTML += `<p class="err">${esc(e.message)}</p>`; }
}
function renderFile(my) {
  const { name, deps, items } = lastFile;
  mountList(my, items, `<h1 style="overflow-wrap:anywhere">${esc(name)}</h1><p class="mute">의존성 ${deps}개 중 취약 패키지 ${new Set(items.flatMap(i => i.pkgs.map(p => p.label))).size}개 · 취약점 ${items.length}건</p>`, {
    showPkg: true,
    extra: its => its.length ? `<button class="chip" id="csv">CSV 복사</button>` : ''
  });
  $('#res').addEventListener('click', async e => {
    if (e.target.id !== 'csv') return;
    const q = s => '"' + String(s ?? '').replace(/"/g, '""') + '"';
    const csv = ['우선순위,ID,KEV,EPSS,CVSS,패키지,수정버전,요약', ...items.map(i => [PRI[i.p].k, i.key, i.kev ? 'Y' : '', i.epss ? i.epss.e : '', i.best?.score ?? '', i.pkgs.map(p => p.label).join(' '), i.pkgs.map(p => p.fix || '').join(' '), i.summary].map(q).join(','))].join('\n');
    try { await navigator.clipboard.writeText(csv); e.target.textContent = '복사됨'; } catch { e.target.textContent = '복사 실패'; }
  });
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
  if (eco === 'nvd') return '#nvd/' + enc(s);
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
$('#file').addEventListener('change', e => { const f = e.target.files[0]; if (f) runFile(f); e.target.value = ''; });

/* ---------- 설정 ---------- */
const dlg = $('#settings');
$('#btnSettings').onclick = () => { $('#nvdKey').value = cfg.nvdKey; $('#tCrit').value = cfg.tCrit; $('#tHigh').value = cfg.tHigh; dlg.showModal(); };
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
  else if (r === 'f' && lastFile) renderFile(navId);
  else showHome();
  window.scrollTo(0, 0);
}
addEventListener('hashchange', route);
route();

if ('serviceWorker' in navigator && (location.protocol === 'https:' || location.hostname === 'localhost')) {
  navigator.serviceWorker.register('sw.js').catch(() => {});
}
}
