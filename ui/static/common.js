// Shared helpers: translations, API calls, number and time formatting.
'use strict';

const NOX = {
  dict: {},
  lang: 'en',
  async init() {
    let lang = 'en';
    try {
      const cfg = await NOX.api('/api/config');
      lang = cfg.lang || 'en';
      NOX.cfg = cfg;
    } catch (e) { /* login and setup pages run without it */ }
    try { lang = localStorage.getItem('aunox.lang') || lang; } catch (e) { /* storage may be blocked */ }
    await NOX.loadLang(lang);
    NOX.applyStatic(document);
  },
  async loadLang(lang) {
    try {
      const r = await fetch('/i18n/' + encodeURIComponent(lang) + '.json', { cache: 'no-cache' });
      if (!r.ok) throw new Error('missing');
      NOX.dict = await r.json(); NOX.lang = lang;
    } catch (e) {
      if (lang !== 'en') return NOX.loadLang('en');
    }
    document.documentElement.lang = NOX.lang;
  },
  t(key, vars) {
    let s = NOX.dict[key];
    if (s === undefined) s = key;
    if (vars) for (const k of Object.keys(vars)) s = s.split('{' + k + '}').join(vars[k]);
    return s;
  },
  applyStatic(root) {
    root.querySelectorAll('[data-t]').forEach((el) => { el.textContent = NOX.t(el.dataset.t); });
    root.querySelectorAll('[data-t-title]').forEach((el) => { el.title = NOX.t(el.dataset.tTitle); });
    root.querySelectorAll('[data-t-aria]').forEach((el) => { el.setAttribute('aria-label', NOX.t(el.dataset.tAria)); });
    root.querySelectorAll('[data-t-ph]').forEach((el) => { el.placeholder = NOX.t(el.dataset.tPh); });
  },
  async api(path, opts) {
    const r = await fetch(path, Object.assign({ credentials: 'same-origin', headers: { 'Content-Type': 'application/json' } }, opts || {}));
    if (r.status === 401) { location.href = '/login'; throw new Error('login'); }
    if (r.status === 409 && path !== '/api/setup') { location.href = '/setup'; throw new Error('setup'); }
    const body = r.headers.get('content-type') && r.headers.get('content-type').includes('json') ? await r.json() : await r.text();
    if (!r.ok) throw new Error((body && body.detail) || r.statusText);
    return body;
  },
  post(path, data) { return NOX.api(path, { method: 'POST', body: JSON.stringify(data || {}) }); },
  esc(s) {
    return String(s == null ? '' : s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
  },
  num(n) { return new Intl.NumberFormat(NOX.lang).format(Math.round(n || 0)); },
  bytes(b) {
    b = b || 0;
    const u = ['B', 'kB', 'MB', 'GB', 'TB']; let i = 0;
    while (b >= 1000 && i < u.length - 1) { b /= 1000; i++; }
    return (i ? b.toFixed(b < 10 ? 1 : 0) : Math.round(b)) + ' ' + u[i];
  },
  // a port with its protocols: 443/tcp, 21116/tcp+udp. ICMP has no ports; there the number is type * 256 + code
  port(p, protos) {
    const l = protos || [];
    if (l.length === 1 && l[0] === 'ICMP') return +p === 2048 || +p === 0 ? 'ping' : 'icmp ' + Math.floor(p / 256) + '/' + p % 256;
    return l.length ? p + '/' + l.join('+').toLowerCase() : String(p);
  },
  bps(v) {
    v = v || 0;
    const u = ['bit/s', 'kbit/s', 'Mbit/s', 'Gbit/s']; let i = 0;
    while (v >= 1000 && i < u.length - 1) { v /= 1000; i++; }
    return (i ? v.toFixed(v < 10 ? 1 : 0) : Math.round(v)) + ' ' + u[i];
  },
  time(ts) { return new Intl.DateTimeFormat(NOX.lang, { hour: '2-digit', minute: '2-digit' }).format(new Date(ts * 1000)); },
  clock(ts) { return new Intl.DateTimeFormat(NOX.lang, { hour: '2-digit', minute: '2-digit', second: '2-digit' }).format(ts ? new Date(ts * 1000) : new Date()); },
  dateTime(ts) { return new Intl.DateTimeFormat(NOX.lang, { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit' }).format(new Date(ts * 1000)); },
  ago(sec) {
    if (sec < 60) return NOX.t('ago.s', { n: Math.max(0, Math.round(sec)) });
    if (sec < 7200) return NOX.t('ago.min', { n: Math.round(sec / 60) });
    return NOX.t('ago.h', { n: Math.round(sec / 3600) });
  },
  // connection categories by destination port (colour of edge strands)
  CATS: [
    { key: 'cat.web', color: '#4ea8ff' }, { key: 'cat.remote', color: '#ff8ad8' },
    { key: 'cat.files', color: '#b48cff' }, { key: 'cat.db', color: '#2dd4bf' }, { key: 'cat.other', color: '#8b9bab' },
    { key: 'cat.signins', color: '#c3e66b' }
  ],
  SIGNINS: 5,
  cat(p) {
    p = +p;
    if (p === -2) return NOX.SIGNINS;           // sign-ins to a cloud service, known from the logs
    if ([80, 443, 8080, 8443, 9000, 7474, 8006, 8000, 8888, 3000].includes(p)) return 0;
    if ([22, 23, 3389, 5900, 5985, 5986, 8291, 1194, 1701, 1723, 500, 4500, 51820, 21114, 21115, 21116, 21117, 21118, 21119].includes(p)) return 1;
    if ([445, 139, 2049, 548, 21, 873, 3260].includes(p)) return 2;
    if ([3306, 5432, 9200, 1433, 1521, 27017, 6379, 11211, 5672, 9092, 10050, 10051, 389, 636, 88].includes(p)) return 3;
    return 4;
  },
  // last two labels of a DNS name (three for co.uk, com.hr and similar): *.1e100.net
  shortName(fqdn) {
    const p = String(fqdn || '').replace(/\.$/, '').split('.');
    if (p.length <= 2) return p.join('.');
    const sld = ['co', 'com', 'net', 'org', 'gov', 'edu', 'ac', 'or', 'ne', 'go', 'mil', 'gv', 'lg'];
    const k = (p[p.length - 1].length === 2 && sld.includes(p[p.length - 2])) ? 3 : 2;
    return p.length <= k ? p.join('.') : '*.' + p.slice(-k).join('.');
  },
  langSwitch(el) {
    if (!el) return;
    el.innerHTML = '<button class="on" aria-pressed="true">EN</button><button title="' + NOX.esc(NOX.t('lang.hr_planned')) + '" aria-disabled="true">HR</button>';
  }
};
// what stands under a name: the address, or for a cloud service that it is one
NOX.addr = (ip) => (ip === 'm365' || ip.startsWith('m365:') ? 'Microsoft 365' : ip);
// Live messages from the server, only while this tab can be seen. A browser opens at most six connections to one
// server for all tabs together, so tabs left open in the background would keep every other page from loading.
NOX.live = (onMessage, onShow, onState = () => {}) => {
  let es = null;
  // after an update a page that stayed open would go on with the old scripts: it loads itself anew
  const mine = (document.querySelector('script[src*="common.js?v="]') || { src: '' }).src.split('?v=')[1] || '';
  let timer = 0;
  const check = async () => {
    clearTimeout(timer); timer = 0;
    try {
      const p = await (await fetch('/api/ping', { cache: 'no-store' })).json();
      if (mine && p.version !== mine) { location.reload(); return; }
      if (es && es.readyState === 2) { stop(); start(); }
    } catch (e) { timer = setTimeout(check, 5000); }            // away while it starts
  };
  const stop = () => { if (es) { es.close(); es = null; } };
  const start = () => {
    if (es || document.hidden) return;
    es = new EventSource('/api/stream');
    es.onopen = () => onState(true);
    es.onerror = () => { onState(false); if (!timer) timer = setTimeout(check, 3000); };
    es.onmessage = (m) => { let msg; try { msg = JSON.parse(m.data); } catch (e) { return; } onMessage(msg); };
  };
  document.addEventListener('visibilitychange', () => { if (document.hidden) stop(); else { start(); onShow(); check(); } });
  window.addEventListener('pagehide', stop);
  window.addEventListener('pageshow', start);
  start();
};
