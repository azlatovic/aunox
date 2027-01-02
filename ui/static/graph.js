// Live network graph: groups as circles, hosts inside, bundled edges between groups.
'use strict';

const S = {
  data: null, win: 30, group: 'all', onlyAtt: false, live: true, hover: null, sel: null,
  gpos: {}, rel: {}, groupsKey: '', vb: { x: 0, y: 0, w: 1000, h: 700 }, nodes: {}, groups: {}, maxC: 1, timer: null,
  inet: 'top', showMon: false, menu: null, next: null, held: false, view: null, drag: null,
  hideCats: new Set(), hideWebInet: false, onlyNew: false, routed: false, q: '', outlined: new Set(), siteBox: {}, openNets: new Set(), hubs: {}, gposR: {},
  by: 'ring', core: {}, since: {}, arrived: 0, fit: {}, gB: {}, slots: {}, cols: {}
};
const PROB = '#c4a1ff';     // a problem reported by Zabbix
const NEWB = '#ffffff';     // new behaviour
const SVC = '#7fe3ff';      // named service
// orange and red mean attacks only: 1 reconnaissance, 2 attempt, 3 confirmed, 4 serious
const LEVEL = ['', '#ff8c2e', '#ff3b41', '#ff3b41', '#ff3b41'], LEVEL_RIM = ['', '#ffc48f', '#ff9a9c', '#ff9a9c', '#ffffff'];
function label(n) { return n.m365 ? n.name.replace('Microsoft 365', 'M365') : n.rdns && n.name === n.ip ? NOX.shortName(n.rdns) : n.name; }
// as it is written under a host: the title of the network already gives the start of an address, and long names are cut.
// On the Internet both stay whole. The full name shows when you point at the host.
function short(n) {
  const t = label(n);
  if (n.pub || n.m365 || n.agg) return t;
  if (/^\d+(\.\d+){3}$/.test(t)) return '..' + t.split('.').slice(2).join('.');
  return t.length > 16 ? t.slice(0, 15) + '…' : t;      // 16 fit as well as 15 and the dots
}
// traffic categories of an edge that are switched on (legend, "hide web to Internet")
function edgeCats(e, ports) {   // ports: only this traffic (-1 = port not kept in the oldest archive)
  const out = {};
  const inet = S.hideWebInet && ((S.nodes[e.a] || {}).g === 'net' || (S.nodes[e.b] || {}).g === 'net') &&
    !(S.nodes[e.a] || {}).svc && !(S.nodes[e.b] || {}).svc;
  Object.entries(e.bytes).forEach(([p, by]) => {
    if (ports && +p >= 0 && !ports.includes(+p)) return;
    const c = NOX.cat(p);
    if (S.hideCats.has(c) || (inet && c === 0)) return;
    out[c] = (out[c] || 0) + (c === NOX.SIGNINS ? e.signs || 0 : by);      // sign-ins: share of the busiest address, 0 to 1
  });
  return out;
}
function curVB() { return S.view || S.vb; }
const ROLE_RING = { monitoring: ['#8b9ab0', '2 3'], router: ['#a3c2f0', '6 3'], scanner: ['#b48cff', '4 2'] };
const $ = (id) => document.getElementById(id);
const WINDOWS = [[30, '30 min'], [60, '1 h'], [480, '8 h'], [1440, '24 h']];

function rad(n) { const r = 9 + 19 * Math.sqrt(Math.min(1, (n.conns || 0) / S.maxC)); return n.panel ? n.panel + (r - 9) * (n.dense ? 0.42 : 0.25) : n.dense ? 5 + (r - 9) * 0.5 : n.m365 ? Math.max(14, Math.min(18, r)) : r; }

function savePos() {
  try { localStorage.setItem('aunox.layout.v8', JSON.stringify({ gpos: S.gpos, routed: S.gposR, rel: S.rel, core: S.core })); } catch (e) { /* optional */ }
}
function loadPos() {
  try { const v = JSON.parse(localStorage.getItem('aunox.layout.v8') || '{}'); S.gpos = v.gpos || {}; S.gposR = v.routed || {}; S.rel = v.rel || {}; S.core = v.core || {}; } catch (e) { /* optional */ }
}

// ---- layout ---------------------------------------------------------------
// Groups packed tightly: named networks first (in the middle), then the others, each on the free
// spot nearest to the centre; the Internet group last, against the cluster on its top-right side.
const GAP = 22, HUB_R = 44;      // room between groups; room a router needs
// the canvas is wide: spread groups in an ellipse of the same shape, not in a circle
function aspect() { const c = $('canvas'); const a = c && c.clientHeight ? c.clientWidth / c.clientHeight : 1.6; return Math.max(1, Math.min(2.6, a || 1.6)); }
// a network is a circle, or a box (half width hw, half height hh) when its hosts stand in panels
const halfW = (g) => g.hw || g.R, halfH = (g) => g.hh || g.R;
// Panels: everything is a rectangle, a network with its title above it, a router with its name, a site with all it holds
const inPanels = () => S.by === 'panels';
const titleLines = (g) => (g.internet || (g.id + ' · ' + shortName(g)).length * 7.9 + 8 <= 2 * g.hw || shortName(g) === g.id ? 1 : 2);
const titleHalf = (g) => (titleLines(g) > 1 ? Math.max(g.id.length, Math.min(shortName(g).length, 2 * g.hw / 7.9)) : (g.id + (shortName(g) === g.id ? '' : ' · ' + shortName(g))).length) * 3.95;
// the cloud round the rows of the Internet: how many bumps it has and how far they stand out
const ARC = 0.6, OUT = ARC - Math.sqrt(ARC * ARC - 0.25);
function bumps(g) {
  const n = Math.max(3, Math.min(6, Math.round(g.hw / 95))), m = g.hh > 130 ? 2 : 1, wide = Array.from({ length: n }, (_, i) => 1 + 0.35 * Math.sin((i + 0.5) / n * Math.PI) + (i % 2 ? 0.12 : 0)), all = wide.reduce((t, v) => t + v, 0);
  return { m, wide: wide.map((v) => v / all * 2 * g.hw), top: Math.max(...wide) / all * 2 * g.hw * OUT, side: 2 * g.hh / m * OUT };
}
function boxOf(g) {
  if (g.internet && g.hw) { const b = bumps(g); return { x0: g.x - g.hw - b.side, x1: g.x + g.hw + b.side, y0: g.y - g.hh - b.top - 26, y1: g.y + g.hh + 4 }; }
  if (g.internet) { const k = g.Rm * 1.05; return { x0: g.x - k * 1.71, x1: g.x + k * 1.57, y0: g.y - k * 1.29 - 24, y1: g.y + k + 4 }; }      // as wide as cloudPath draws it
  if (g.hub) return { x0: g.x - 40, x1: g.x + 40, y0: g.y - 24, y1: g.y + 42 };
  return { x0: g.x - g.hw, x1: g.x + g.hw, y0: g.y - g.hh - (titleLines(g) > 1 ? 36 : 22), y1: g.y + g.hh };
}
function boundsOf(B) { return { x0: Math.min(...B.map((b) => b.x0)), x1: Math.max(...B.map((b) => b.x1)), y0: Math.min(...B.map((b) => b.y0)), y1: Math.max(...B.map((b) => b.y1)) }; }
function siteRect(ms) { const b = boundsOf(ms.map(boxOf)); return { x0: b.x0 - 12, x1: b.x1 + 12, y0: b.y0 - 6, y1: b.y1 + 12 }; }
function unitBox(u) {
  if (!u.site) return boxOf(u.ms[0]);
  const b = siteRect(u.ms), w = u.site.length * 6, m = (b.x0 + b.x1) / 2;
  return { x0: Math.min(b.x0, m - w), x1: Math.max(b.x1, m + w), y0: b.y0 - 32, y1: b.y1 };
}
const apart = (a, b) => Math.max(b.x0 - a.x1, a.x0 - b.x1, b.y0 - a.y1, a.y0 - b.y1);      // room between two rectangles
function between(a, b) {      // free room between two networks, negative when they overlap
  if (inPanels()) return apart(boxOf(a), boxOf(b));
  const dx = Math.abs(a.x - b.x), dy = Math.abs(a.y - b.y);
  if (!a.hw !== !b.hw) {      // a circle beside a box: from its middle to the nearest point of the box
    const c = a.hw ? b : a, q = a.hw ? a : b;
    return Math.hypot(Math.max(0, dx - q.hw), Math.max(0, dy - q.hh)) - c.R;
  }
  return a.hw ? Math.max(dx - halfW(a) - halfW(b), dy - halfH(a) - halfH(b)) : Math.hypot(dx, dy) - a.R - b.R;
}
const holds = (g, x, y, more) => (g.hw ? Math.abs(x - g.x) < g.hw + more && Math.abs(y - g.y) < g.hh + more : Math.hypot(x - g.x, y - g.y) < g.R + more);
function rim(g, o) {          // where a line from its middle to o leaves it
  const dx = o.x - g.x, dy = o.y - g.y;
  if (g.hw) {
    const b = g.internet ? bumps(g) : { side: 0, top: 0 }, w = g.hw + b.side * 0.75, h = g.hh + (dy < 0 ? b.top * 0.6 : 0);
    const k = Math.min(w / (Math.abs(dx) || 1e-6), h / (Math.abs(dy) || 1e-6)), p = { x: g.x + dx * k, y: g.y + dy * k };
    if (!g.internet && p.y < g.y - g.hh + 1) {      // at the top: beside the title, not on it
      const free = Math.min(g.hw, titleHalf(g) + 14); if (Math.abs(p.x - g.x) < free) p.x = g.x + (dx < 0 ? -free : free);
    }
    return p;
  }
  const d = Math.hypot(dx, dy) || 1, q = g.internet ? g.Rm * 1.05 : g.R; return { x: g.x + dx / d * q, y: g.y + dy / d * q };
}

// Networks of one site (company, location) stay together: they are placed and moved as one unit. A unit also keeps
// the ground between its networks free, so that the outline around them never takes in somebody else's network.
function unitsOf(G) {
  const by = {}, out = [];
  G.forEach((g) => { if (g.site && !g.internet) (by[g.site] = by[g.site] || []).push(g); else out.push({ ms: [g], x: g.x || 0, y: g.y || 0 }); });
  Object.entries(by).forEach(([site, ms]) => out.push(ms.length > 1 ? { site, ms } : { ms }));
  return out;
}
// half the width of a network's title as it is written inside an outline
const titleW = (c) => Math.min(halfW(c) + 60, (c.id + ' · ' + shortName(c)).length * 3.95 + 8);
// Shapes are compared by how far they reach in 32 directions: exact enough for circles and convex outlines, and fast.
const DIRS = Array.from({ length: 32 }, (_, k) => [Math.cos(k * Math.PI / 16), Math.sin(k * Math.PI / 16)]);
function outlinePts(ms) {    // the points an outline has to go round: networks with their titles, and routers
  if (inPanels()) { const b = siteRect(ms); return [[b.x0, b.y0], [b.x1, b.y0], [b.x1, b.y1], [b.x0, b.y1]]; }
  const pts = [], ring = (x, y, a, b) => DIRS.forEach(([c, d]) => pts.push([x + c * a, y + d * b]));
  ms.forEach((g) => {
    if (g.hub) { ring(g.x, g.y, HUB_R + 14, HUB_R + 10); return; }
    const w = titleW(g), h = halfH(g);
    ring(g.x, g.y, g.R + 16, g.R + 16);
    pts.push([g.x - w, g.y - h - 28], [g.x + w, g.y - h - 28]);
  });
  return pts;
}
function unitShape(u) {
  if (inPanels()) { const b = unitBox(u); return DIRS.map(([c, d]) => Math.max(b.x0 * c, b.x1 * c) + Math.max(b.y0 * d, b.y1 * d)); }
  if (!u.site) { const g = u.ms[0], k = g.Rm * 1.05; return DIRS.map(([c, d]) => g.x * c + g.y * d + (g.internet ? Math.hypot(c * k * 1.71, d * k * 1.3) : g.R)); }
  const pts = outlinePts(u.ms), xs = pts.map((p) => p[0]), top = Math.min(...pts.map((p) => p[1])), mid = (Math.min(...xs) + Math.max(...xs)) / 2;
  pts.push([mid - u.site.length * 5, top - 26], [mid + u.site.length * 5, top - 26]);      // the name of the site above it
  return DIRS.map(([c, d]) => Math.max(...pts.map(([x, y]) => x * c + y * d)));
}
function packUnit(u) {       // its own networks side by side, the biggest in the middle
  const ms = u.ms.filter((g) => !g.hub).sort((a, b) => b.R - a.R), done = [];
  ms.splice(1, 0, ...u.ms.filter((g) => g.hub));      // its routers beside the biggest network, the rest around them
  ms.forEach((g) => {
    g.x = 0; g.y = 0;
    for (let k = 1; done.length && k < 20000; k++) {      // room for the title of the lower one between two of them
      if (done.every((o) => { const dy = Math.abs(o.y - g.y); return Math.hypot(o.x - g.x, dy) >= o.R + g.R + GAP * 0.7 + (dy > Math.abs(o.x - g.x) * 0.6 ? 14 : 0); })) break;
      const a = k * 2.39996, r = 8 * Math.sqrt(k); g.x = Math.cos(a) * r * 1.15; g.y = Math.sin(a) * r / 1.15;
    }
    done.push(g);
  });
}
const shift = (u, dx, dy) => u.ms.forEach((g) => { g.x += dx; g.y += dy; });
function clash(A, B, dx, dy) {     // how much A moved by (dx, dy) overlaps B, and the shortest way out
  let worst = Infinity, ux = 0, uy = 0;
  for (let k = 0; k < 32; k++) {
    const [c, d] = DIRS[k], o = A[k] + dx * c + dy * d + B[(k + 16) % 32] + (inPanels() ? SPACE : GAP);
    if (o < worst) { worst = o; ux = -c; uy = -d; if (o <= 0) break; }
  }
  return { worst: Math.max(0, worst), ux, uy };
}

// ---- layout of rectangles (Panels) ---
// Every box goes where the whole drawing stays smallest in the shape of the canvas: against the side of one that
// stands already. Several orders are tried and the tightest is kept. What stands already is never moved here.
const SPACE = 16;
function packBoxes(items, fixed, ar) {      // items: {w, h, corner, near}; returns the top left corner of each
  const B = fixed.slice(), out = items.map((it) => {
    let best = null, cost = Infinity; const all = B.length ? boundsOf(B) : null;
    const test = (x, y) => {
      const b = { x0: x, x1: x + it.w, y0: y, y1: y + it.h }, W = Math.max(all.x1, b.x1) - Math.min(all.x0, b.x0), H = Math.max(all.y1, b.y1) - Math.min(all.y0, b.y0);
      const mx = x + it.w / 2, my = y + it.h / 2, to = it.corner ? { x: all.x1, y: all.y0 } : it.near || { x: (B[0].x0 + B[0].x1) / 2, y: (B[0].y0 + B[0].y1) / 2 };
      const c = Math.max(W, H * ar) + 0.25 * (W + H * ar) + (it.corner || it.near ? 0.3 : 0.12) * Math.hypot(mx - to.x, (my - to.y) * ar);
      if (c < cost - 0.01 && B.every((o) => apart(b, o) >= SPACE - 0.01)) { cost = c; best = b; }
    };
    if (!B.length) best = { x0: 0, y0: 0, x1: it.w, y1: it.h };
    else B.forEach((p) => {
      const xs = B.flatMap((o) => [o.x0, o.x1 - it.w, o.x1 + SPACE, o.x0 - SPACE - it.w]).filter((x) => x < p.x1 && x + it.w > p.x0);
      const ys = B.flatMap((o) => [o.y0, o.y1 - it.h, o.y1 + SPACE, o.y0 - SPACE - it.h]).filter((y) => y < p.y1 && y + it.h > p.y0);
      new Set(xs).forEach((x) => { test(x, p.y1 + SPACE); test(x, p.y0 - SPACE - it.h); });
      new Set(ys).forEach((y) => { test(p.x1 + SPACE, y); test(p.x0 - SPACE - it.w, y); });
    });
    B.push(best); return best;
  });
  const b = boundsOf(B); return { at: out, size: Math.max(b.x1 - b.x0, (b.y1 - b.y0) * ar), area: (b.x1 - b.x0) * (b.y1 - b.y0) };
}
const moveTo = (u, b) => { const o = u.ms.length > 1 || u.site ? unitBox(u) : boxOf(u.ms[0]); shift(u, b.x0 - o.x0, b.y0 - o.y0); };
function packSite(u, pos, ar) {      // its networks and routers; those with a place keep it
  const stay = u.ms.filter((g) => pos[g.id]), rest = u.ms.filter((g) => !stay.includes(g));
  stay.forEach((g) => { g.x = pos[g.id].x; g.y = pos[g.id].y; });
  const size = (g) => { g.x = 0; g.y = 0; const b = boxOf(g); return { g, w: b.x1 - b.x0, h: b.y1 - b.y0 }; }, I = rest.map(size);
  const nets = I.filter((i) => !i.g.hub), hubs = I.filter((i) => i.g.hub); let best = null;
  [(i) => i.w * i.h, (i) => i.h, (i) => i.w].forEach((by) => {
    const L = nets.slice().sort((a, b) => by(b) - by(a)); L.splice(1, 0, ...hubs);
    (stay.length ? [ar] : [0.8, 1.1, 1.5, 2, 2.8]).forEach((a) => {
      const p = packBoxes(L, stay.map(boxOf), a), score = p.area * (1 + 0.15 * Math.abs(Math.log(a / ar)));
      if (!best || score < best.score) best = { L, p, score };
    });
  });
  best.L.forEach((i, k) => moveTo({ ms: [i.g] }, best.p.at[k]));
}
function layoutBoxes(G, rt, full, pos) {
  const at = full ? {} : Object.assign({}, pos, pos['#hubs']), ar = aspect(), H = rt ? hubMembers(rt) : [], owner = {}, most = {};
  const U = unitsOf(G.concat(H)), known = (u) => u.ms.some((g) => at[g.id]), prim = (u) => u.ms.some((g) => g.id === S.data.primary);
  if (rt) rt.paths.forEach((p) => [p.a, p.b].forEach((id) => { if (!((p.bytes || 1) <= most[id])) { most[id] = p.bytes || 1; owner[id] = p.via[0]; } }));
  U.forEach((u) => packSite(u, at, Math.min(1.6, ar)));
  const old = U.filter(known), fresh = U.filter((u) => !known(u)), isNet = (u) => u.ms.some((g) => g.internet);
  if (old.length) relaxUnits(old);
  const items = fresh.map((u) => { const b = unitBox(u); return { u, w: b.x1 - b.x0, h: b.y1 - b.y0, corner: isNet(u) }; });
  const place = (L) => packBoxes(L, old.map(unitBox), ar); let best = null;
  [(i) => i.w * i.h, (i) => i.h, (i) => i.w, (i) => Math.max(i.w, i.h * ar)].forEach((by) => {      // the middle first, sites, the others, the Internet last
    const L = items.slice().sort((a, b) => (a.corner ? 1 : 0) - (b.corner ? 1 : 0) || (prim(b.u) ? 1 : 0) - (prim(a.u) ? 1 : 0) || (b.u.site ? 1 : 0) - (a.u.site ? 1 : 0) || by(b) - by(a));
    let p = place(L);
    if (rt) {      // networks without a site stand near the router that joins them to the rest
      const where = {}; L.forEach((i, k) => i.u.ms.forEach((g) => { if (g.hub) where[g.id] = { x: (p.at[k].x0 + p.at[k].x1) / 2, y: (p.at[k].y0 + p.at[k].y1) / 2 }; }));
      old.forEach((u) => u.ms.forEach((g) => { if (g.hub) where[g.id] = { x: g.x, y: g.y }; }));
      L.forEach((i) => { i.near = !i.u.site && !i.corner && !i.u.ms[0].hub ? where[owner[i.u.ms[0].id]] : null; });
      const q = place(L); if (q.size < p.size * 1.08) p = q;
    }
    if (!best || p.size < best.p.size) best = { L, p };
  });
  best.L.forEach((i, k) => moveTo(i.u, best.p.at[k]));
  G.forEach((g) => { pos[g.id] = { x: g.x, y: g.y }; });
  if (rt) { pos['#hubs'] = {}; H.forEach((h) => { pos['#hubs'][h.id] = { x: h.x, y: h.y }; }); }
}

function layoutGroups(G, E, full, pos) {
  const named = (g) => !g.internet && g.label.includes(' · '), prim = (g) => g.id === (S.data && S.data.primary);
  if (inPanels()) { layoutBoxes(G, null, full, pos); return; }
  const U = unitsOf(G), size = (u) => Math.max(...u.ms.map((g) => g.R)), some = (u, f) => u.ms.some(f) ? 1 : 0;
  U.sort((a, b) => (some(b, prim) - some(a, prim)) || (some(a, (g) => g.internet) - some(b, (g) => g.internet)) || (some(b, named) - some(a, named)) || (size(b) - size(a)));
  const placed = [], ar = aspect();
  U.forEach((u) => {
    u.old = !full && u.ms.every((g) => pos[g.id]);
    if (u.old) {
      u.ms.forEach((g) => { g.x = pos[g.id].x; g.y = pos[g.id].y; });
      if (u.site && u.ms.some((a, i) => u.ms.some((b, k) => k > i && between(a, b) < Math.min(GAP - 1, GAP)))) {   // one of them grew
        const cx = u.ms.reduce((t, g) => t + g.x, 0) / u.ms.length, cy = u.ms.reduce((t, g) => t + g.y, 0) / u.ms.length; packUnit(u); shift(u, cx, cy);
      }
      placed.push(u);
    } else packUnit(u);
    u.shape = unitShape(u);
  });
  U.forEach((u) => {
    if (u.old) return;
    const ok = (x, y) => placed.every((o) => clash(u.shape, o.shape, x, y).worst <= 0);
    let spot = { x: 0, y: 0 }, hit = false;
    if (u.ms[0].internet) for (let t = 0; t < 20000 && !hit; t += 10) { if (ok(Math.SQRT1_2 * t, -Math.SQRT1_2 * t)) { spot = { x: Math.SQRT1_2 * t, y: -Math.SQRT1_2 * t }; hit = true; } }
    for (let k = 0; k < 12000 && !hit; k++) {
      const a = k * 2.39996, r = 14 * Math.sqrt(k), x = Math.cos(a) * r * Math.sqrt(ar), y = Math.sin(a) * r / Math.sqrt(ar);
      if (ok(x, y)) { spot = { x, y }; hit = true; }
    }
    shift(u, spot.x, spot.y); u.shape = unitShape(u); placed.push(u);
  });
  relaxUnits(U);
  G.forEach((g) => { pos[g.id] = { x: g.x, y: g.y }; });
}
// units that grew since they were placed push overlapping neighbours just enough; the Internet and fixed ones stay
function relaxUnits(U) {
  const stays = (u) => u.ms.some((g) => g.internet || g.fixed);
  U.forEach((u) => { u.shape = unitShape(u); });
  for (let it = 0; it < 200; it++) {
    let moved = false;
    for (let i = 0; i < U.length; i++) for (let j = i + 1; j < U.length; j++) {
      const a = U[i], b = U[j], c = clash(a.shape, b.shape, 0, 0);
      if (c.worst <= 0.5) continue;
      const af = stays(a) && !stays(b), bf = stays(b) && !stays(a), f = c.worst / (af || bf ? 1 : 2) + 0.5;
      if (!af) { shift(a, c.ux * f, c.uy * f); a.shape = unitShape(a); }
      if (!bf) { shift(b, -c.ux * f, -c.uy * f); b.shape = unitShape(b); }
      moved = true;
    }
    if (!moved) break;
  }
}
function loosen(ms) {        // networks of one site that grew into each other
  let any = false;
  for (let it = 0; it < 60; it++) {
    let moved = false;
    ms.forEach((a, i) => ms.forEach((b, k) => {
      if (k <= i) return;
      const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1, o = -between(a, b);
      if (o <= 0) return;
      if (inPanels()) {      // boxes: the short way out, sideways or up and down
        const p = boxOf(a), q = boxOf(b), f = (o + SPACE) / 2, side = Math.max(q.x0 - p.x1, p.x0 - q.x1) > Math.max(q.y0 - p.y1, p.y0 - q.y1);
        if (side) { const k = dx < 0 ? -f : f; a.x -= k; b.x += k; } else { const k = dy < 0 ? -f : f; a.y -= k; b.y += k; }
        moved = any = true; return;
      }
      const f = (o + 6) / 2 / d; a.x -= dx * f; a.y -= dy * f; b.x += dx * f; b.y += dy * f; moved = any = true;
    }));
    if (!moved) break;
  }
  return any;
}
// between two layouts: a network that grew into its neighbour pushes it aside, just enough; everything else stays
function makeRoom(G, rt, pos) {
  const H = rt ? hubMembers(rt, pos['#hubs']) : [], U = unitsOf(G.concat(H));
  let tight = false;
  U.forEach((u) => { tight = loosen(u.ms) || tight; u.shape = unitShape(u); });
  if (!tight && !U.some((a, i) => U.some((b, k) => k > i && clash(a.shape, b.shape, 0, 0).worst > (inPanels() ? SPACE * 0.7 : GAP * 0.6)))) return;
  relaxUnits(U);
  G.forEach((g) => { pos[g.id] = { x: g.x, y: g.y }; });
  if (rt) { pos['#hubs'] = {}; H.forEach((h) => { pos['#hubs'][h.id] = { x: h.x, y: h.y }; }); }
}
// "Through routers": a site keeps its networks and its routers together. The site with the primary network is in the
// middle, then the other sites; networks without a site stay near the router that joins them to the rest.
function hubMembers(rt, at) { return rt.routers.map((r) => Object.assign({ hub: true, id: r.id, site: r.site, R: HUB_R, x: 0, y: 0 }, at && at[r.id])); }
function layoutRouted(G, rt, pos, full) {
  if (inPanels()) { layoutBoxes(G, rt, full, pos); return; }
  const prim = G.find((g) => g.id === S.data.primary) || G.filter((g) => !g.internet).sort((a, b) => b.R - a.R)[0];
  if (!prim) return layoutGroups(G, [], true, pos);
  const H = hubMembers(rt), owner = {}, best = {}, ar = aspect(), placed = [];
  rt.paths.forEach((p) => [[p.a, p.b], [p.b, p.a]].forEach(([gid, other]) => {
    const w = (p.bytes || 1) * (other === prim.id ? 4 : 1);
    if (!(gid in best) || w > best[gid]) { best[gid] = w; owner[gid] = p.via[0]; }
  }));
  const U = unitsOf(G.concat(H)), size = (u) => u.ms.reduce((t, g) => t + g.R * g.R, 0);
  const put = (u, at) => {
    packUnit(u); u.shape = unitShape(u);
    const ok = (x, y) => placed.every((o) => clash(u.shape, o.shape, x, y).worst <= 0);
    let spot = null;
    if (u.ms[0].internet) for (let t = 0; t < 20000 && !spot; t += 10) { const x = Math.SQRT1_2 * Math.sqrt(ar) * t, y = -Math.SQRT1_2 / Math.sqrt(ar) * t; if (ok(x, y)) spot = { x, y }; }
    for (let k = 0; k < 12000 && !spot; k++) {
      const a = k * 2.39996, r = 14 * Math.sqrt(k), x = at.x + Math.cos(a) * r * Math.sqrt(ar), y = at.y + Math.sin(a) * r / Math.sqrt(ar);
      if (ok(x, y)) spot = { x, y };
    }
    spot = spot || { x: 0, y: 0 };
    shift(u, spot.x, spot.y); u.shape = unitShape(u); placed.push(u);
  };
  const o = { x: 0, y: 0 }, isNet = (u) => u.ms.some((g) => g.internet), free = (u) => !u.ms[0].site && !isNet(u);
  const nets = U.filter((u) => free(u) && !u.ms[0].hub && u.ms[0] !== prim).sort((a, b) => size(b) - size(a));
  const near = (id) => nets.filter((u) => owner[u.ms[0].id] === id);
  put(U.find((u) => u.ms.includes(prim)), o);
  U.filter((u) => u.ms[0].site && !u.ms.includes(prim)).sort((a, b) => size(b) - size(a)).forEach((u) => put(u, o));
  U.filter((u) => free(u) && u.ms[0].hub).forEach((u) => { put(u, o); near(u.ms[0].id).forEach((v) => put(v, u.ms[0])); });
  nets.filter((u) => !placed.includes(u)).forEach((u) => put(u, H.find((h) => h.id === owner[u.ms[0].id]) || o));
  U.filter(isNet).forEach((u) => put(u, o));
  relaxUnits(U);
  G.forEach((g) => { pos[g.id] = { x: g.x, y: g.y }; });
  pos['#hubs'] = {}; H.forEach((h) => { pos['#hubs'][h.id] = { x: h.x, y: h.y }; });
}

// virtual machines of one hypervisor sit together inside their network
function hvKey(n) { return n.runs_on || ''; }

function blockR(vms) { return Math.sqrt(vms.reduce((t, n) => t + Math.pow(rad(n) + 15, 2), 0)) * 1.15 + 8; }
const BOX = 1.42;   // a box round a circle reaches √2 of its radius at the corners
// first free spot on a sunflower around (cx, cy) within lim, clear of placed hosts and of the areas to avoid
function freeIn(cx, cy, lim, n, placed, avoid, gap) {
  const N = 80 + placed.length * 4 + avoid.length * 160;      // boxes take away many of the spots
  let best = null, bestD = -1e9, away = null, awayD = -1e9;
  for (let k = 0; k < N; k++) {
    const a = k * 2.39996, r = Math.sqrt((k + 0.5) / N) * lim, x = cx + Math.cos(a) * r, y = cy + Math.sin(a) * r;
    // the area is drawn as a box round its block: keep clear of the box corners too
    const clear = avoid.length ? Math.min(...avoid.map((b) => Math.hypot(b.x - x, b.y - y) - b.r * BOX - rad(n) - 10)) : 1e9;
    if (clear < 0) { if (clear > awayD) { awayD = clear; away = { x, y }; } continue; }
    const d = placed.length ? Math.min(...placed.map((o) => Math.hypot(o.x - x, o.y - y) - rad(o) - rad(n))) : 1e9;
    if (d >= gap) return { x, y };
    if (d > bestD) { bestD = d; best = { x, y }; }
  }
  return best || away || { x: cx, y: cy };   // never drop a host into an area just because the network is full
}

// A network holding hypervisors: each hypervisor first gets a round block of room, its VMs are packed into it,
// and every other host is placed outside the blocks. Hosts already placed stay where they are.
function layoutWithAreas(g, ms, full) {
  const by = {};
  ms.forEach((n) => { const k = hvKey(n); if (k) (by[k] = by[k] || []).push(n); });
  const keys = Object.keys(by).filter((k) => by[k].length > 1);
  if (!keys.length) return false;
  S.blocks = S.blocks || {};
  const old = (!full && S.blocks[g.id]) || {};
  const blocks = [];
  keys.sort((a, b) => by[b].length - by[a].length).forEach((k) => {
    const r = blockR(by[k]);
    // areas are drawn as boxes: two blocks must be far enough apart that their boxes (corners) do not touch
    const apart = (b, x, y, rr) => Math.hypot(b.x - x, b.y - y) >= (b.r + rr) * BOX + 16;
    if (old[k] && Math.abs(old[k].r - r) < r * 0.25) {
      const o = { k, x: g.x + old[k].dx, y: g.y + old[k].dy, r: Math.max(r, old[k].r) };
      if (blocks.every((b) => apart(b, o.x, o.y, o.r))) { blocks.push(o); return; }   // its old place is still free
    }
    let spot = null;
    for (let i = 0; i < 8000 && !spot; i++) {
      const a = i * 2.39996, d = 3 * Math.sqrt(i), x = g.x + Math.cos(a) * d, y = g.y + Math.sin(a) * d;
      if (d + r > g.Rm - 8 && i > 0) continue;
      if (blocks.every((b) => apart(b, x, y, r))) spot = { x, y };
    }
    if (!spot) {   // no room left inside: next to the others, never on top of them
      for (let i = 0; i < 20000 && !spot; i++) {
        const a = i * 2.39996, d = 3 * Math.sqrt(i), x = g.x + Math.cos(a) * d, y = g.y + Math.sin(a) * d;
        if (blocks.every((b) => apart(b, x, y, r))) spot = { x, y };
      }
    }
    spot = spot || { x: g.x, y: g.y };
    blocks.push({ k, x: spot.x, y: spot.y, r });
  });
  S.blocks[g.id] = {};
  blocks.forEach((b) => { S.blocks[g.id][b.k] = { dx: b.x - g.x, dy: b.y - g.y, r: b.r }; });
  // a host keeps its place only if that place is still right: a VM inside its hypervisor's area,
  // anyone else clear of every area (places from before the areas existed are checked too)
  const rightPlace = (n, x, y) => {
    const b = blocks.find((v) => v.k === hvKey(n));
    if (b) return Math.hypot(b.x - x, b.y - y) <= b.r - rad(n) - 4;
    return blocks.every((v) => Math.hypot(v.x - x, v.y - y) >= v.r * BOX + rad(n) + 6);
  };
  const placed = [];
  ms.forEach((n) => {
    const r = S.rel[n.ip];
    if (full || !r || r.g !== g.id) return;
    const x = g.x + r.dx, y = g.y + r.dy;
    // hosts grow with their traffic: one that now overlaps an already placed host gets a new place
    const free = placed.every((o) => Math.hypot(o.x - x, o.y - y) >= rad(o) + rad(n) + 2);
    if (rightPlace(n, x, y) && free) { n.x = x; n.y = y; placed.push(n); }
  });
  ms.filter((n) => !placed.includes(n)).sort((a, b) => rad(b) - rad(a)).forEach((n) => {
    const b = blocks.find((x) => x.k === hvKey(n));
    const p = b ? freeIn(b.x, b.y, Math.max(4, b.r - rad(n) - 8), n, placed, [], 8)
      : freeIn(g.x, g.y, Math.max(10, g.Rm - rad(n) - 16), n, placed, blocks, n.dense ? 6 : 20);
    n.x = p.x; n.y = p.y; placed.push(n);
  });
  ms.forEach((n) => { S.rel[n.ip] = { g: g.id, dx: n.x - g.x, dy: n.y - g.y, k: hvKey(n) || '' }; });
  return true;
}

// cloud services stand in rows of their own at the top of the Internet, where their names have room
const TEN_ROW = 46;
function tenantRows(g, ms) {
  const ts = ms.filter((n) => n.m365).sort((a, b) => a.name.localeCompare(b.name)), per = Math.max(1, Math.floor(g.R / 110));
  return { ts, per, rows: Math.ceil(ts.length / per) };
}
function layoutInternet(g, ms, E, full) {
  const { ts, per, rows } = tenantRows(g, ms), down = rows * TEN_ROW / 2;
  ts.forEach((n, i) => {
    const row = Math.floor(i / per), inRow = Math.min(per, ts.length - row * per);
    n.x = g.x + (i % per - (inRow - 1) / 2) * 130; n.y = g.y - g.Rm + row * TEN_ROW + 8;
  });
  layoutMembers(Object.assign({}, g, { y: g.y + down, Rm: g.Rm - down }), ms.filter((n) => !n.m365), E.filter((e) => !(S.nodes[e.a] || {}).m365 && !(S.nodes[e.b] || {}).m365), full);
}
function layoutMembers(g, ms, E, full) {
  if (layoutWithAreas(g, ms, full)) return;
  const deg = {}; E.forEach((e) => { deg[e.a] = (deg[e.a] || 0) + 1; deg[e.b] = (deg[e.b] || 0) + 1; });
  if (full) {
    ms.sort((a, b) => (deg[b.ip] || 0) - (deg[a.ip] || 0) || b.bytes - a.bytes);
    ms.forEach((n, i) => { const r = i === 0 ? 0 : (g.Rm - 30) * Math.sqrt(i / ms.length); const a = i * 2.39996; n.x = g.x + Math.cos(a) * r; n.y = g.y + Math.sin(a) * r; });
  } else {
    const placed = [];
    ms.forEach((n) => { const r = S.rel[n.ip]; if (r && r.g === g.id) { n.x = g.x + r.dx; n.y = g.y + r.dy; placed.push(n); } });
    ms.filter((n) => !placed.includes(n)).forEach((n) => {   // newcomers: first free spot from the centre outwards
      const N = 40 + ms.length * 4, lim = Math.max(10, g.Rm - rad(n) - 16);
      let best = null, bestD = -1e9;
      for (let k = 0; k < N; k++) {
        const a = k * 2.39996, r = Math.sqrt((k + 0.5) / N) * lim;
        const x = g.x + Math.cos(a) * r, y = g.y + Math.sin(a) * r;
        const d = placed.length ? Math.min(...placed.map((o) => Math.hypot(o.x - x, o.y - y) - rad(o) - rad(n))) : 1e9;
        if (d >= 26) { best = { x, y }; break; }
        if (d > bestD) { bestD = d; best = { x, y }; }
      }
      n.x = best.x; n.y = best.y; placed.push(n);
    });
  }
  // full layout moves everybody; a refresh moves only newcomers, so hosts you are looking at stay put
  const moving = (full || (S.shrunk && S.shrunk.has(g.id))) ? ms : ms.filter((n) => !(S.rel[n.ip] && S.rel[n.ip].g === g.id));
  // pairwise work grows with the square of the hosts in a group: fewer rounds for big groups
  const iters = full ? Math.max(40, Math.min(200, Math.round(60000 / Math.max(1, ms.length * ms.length) * 10))) : (moving.length ? 40 : 0);
  for (let it = 0; it < iters; it++) {
    moving.forEach((n) => { n.fx = (g.x - n.x) * (full ? 0.02 : 0.01); n.fy = (g.y - n.y) * (full ? 0.02 : 0.01); });
    if (full) E.forEach((e) => {
      const a = S.nodes[e.a], b = S.nodes[e.b]; if (a.g !== g.id || b.g !== g.id) return;
      const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 1, k = (d - 80) * 0.02;
      a.fx += dx / d * k; a.fy += dy / d * k; b.fx -= dx / d * k; b.fy -= dy / d * k;
    });
    moving.forEach((a) => {
      ms.forEach((b) => {
        if (a === b) return;
        const dx = b.x - a.x, dy = b.y - a.y, d = Math.hypot(dx, dy) || 0.1;
        const need = rad(a) + rad(b) + 30, share = moving.includes(b) ? 0.5 : 1;
        if (d < need) { const f = (need - d) * share * 0.5; a.fx -= dx / d * f; a.fy -= dy / d * f; }
        const lw = (a.name.length + b.name.length) * 3.4 + 12, ly = (a.y + rad(a)) - (b.y + rad(b));
        if (Math.abs(ly) < 18 && Math.abs(dx) < lw) { const f = (lw - Math.abs(dx)) * 0.15 * share * (dx < 0 ? -1 : 1); a.fx -= f; }
      });
    });
    moving.forEach((n) => {
      n.x += n.fx; n.y += n.fy;
      const dx = n.x - g.x, dy = n.y - g.y, d = Math.hypot(dx, dy), lim = Math.max(0, g.Rm - rad(n) - 16);
      if (d > lim) { n.x = g.x + dx / (d || 1) * lim; n.y = g.y + dy / (d || 1) * lim; }
    });
  }
  ms.forEach((n) => { S.rel[n.ip] = { g: g.id, dx: n.x - g.x, dy: n.y - g.y }; });
}

// routers between the groups: a free spot near the middle of the networks they join
function placeHubs(G) {
  S.hubs = {};
  const rt = routing();
  if (!rt || !G.length) return;
  const placed = G.map((g) => ({ x: g.x, y: g.y, R: g.R, hw: g.hw, hh: g.hh }));
  const fixed = (S.routed && S.gposR['#hubs']) || {};
  Object.entries(fixed).forEach(([id, h]) => { if (rt.routers.some((r) => r.id === id)) { S.hubs[id] = h; placed.push({ x: h.x, y: h.y, R: 30 }); } });
  rt.routers.forEach((r) => {
    if (S.hubs[r.id]) return;
    const joined = new Set(); rt.paths.forEach((p) => { if (p.via[0] === r.id) { joined.add(p.a); joined.add(p.b); } });
    const gs = G.filter((g) => joined.has(g.id)); const use = gs.length ? gs : G;
    const cx = use.reduce((t, g) => t + g.x, 0) / use.length, cy = use.reduce((t, g) => t + g.y, 0) / use.length;
    let spot = { x: cx, y: cy };
    for (let k = 0; k < 20000; k++) {
      const a = k * 2.39996, rr = 6 * Math.sqrt(k), x = cx + Math.cos(a) * rr, y = cy + Math.sin(a) * rr;
      if (placed.every((o) => !holds(o, x, y, 70))) { spot = { x, y }; break; }
    }
    S.hubs[r.id] = spot; placed.push({ x: spot.x, y: spot.y, R: 30 });
  });
}
function routing() {
  const rt = S.data && S.data.routing;
  return rt && rt.routers && rt.routers.length ? rt : null;
}

// A network that grew for a while (a scan, a burst of new hosts) shrinks back once it has been at least
// 30 % bigger than it needs for 10 minutes, and only while you are not pointing at anything.
// Its hosts keep their arrangement, just closer together; the nearest networks move in a little.
const SHRINK_AFTER_MS = 10 * 60 * 1000;
function shrinkGroups(G, full) {
  S.bigSince = S.bigSince || {}; S.shrunk = new Set();
  if (full) { S.bigSince = {}; return; }
  const now = Date.now(), pos = (S.routed && routing()) ? S.gposR : S.gpos;
  G.forEach((g) => {
    if (g.hw ? g.hw * g.hh <= g.need.hw * g.need.hh * 1.3 : g.R <= g.Rneed * 1.3) { delete S.bigSince[g.id]; return; }
    S.bigSince[g.id] = S.bigSince[g.id] || now;
    if (held() || now - S.bigSince[g.id] < SHRINK_AFTER_MS) return;
    S.tidyDue = true;
    if (g.hw) {      // a box: its hosts stand from the top left, so only the empty edge goes
      g.x -= g.hw - g.need.hw; g.y -= g.hh - g.need.hh; pos[g.id] = { x: g.x, y: g.y };
      g.hw = g.need.hw; g.hh = g.need.hh; g.R = g.Rneed; S.gB[g.id] = [g.hw, g.hh]; S.gR[g.id] = g.R; S.gLaid[g.id] = g.R; delete S.bigSince[g.id]; return;
    }
    const oldR = g.R, oldRm = g.Rm;
    g.R = g.Rneed; g.Rm = g.internet ? g.R / 1.4 : g.R;
    const k = g.Rm / oldRm;
    if (!g.plan) Object.values(S.rel).forEach((r) => { if (r.g === g.id) { r.dx *= k; r.dy *= k; } });
    const rt = S.routed && routing(), H = rt ? hubMembers(rt, pos['#hubs']) : [], units = unitsOf(G.concat(H));
    G.forEach((b) => {   // close neighbours move towards it by part of the room it gave back
      if (b === g || b.site) return;
      const dx = g.x - b.x, dy = g.y - b.y, d = Math.hypot(dx, dy) || 1;
      if (d - oldR - b.R < 80) { const m = (oldR - g.R) * 0.7; b.x += dx / d * m; b.y += dy / d * m; }
    });
    g.fixed = true; relaxUnits(units); g.fixed = false;
    if (rt) { pos['#hubs'] = {}; H.forEach((h) => { pos['#hubs'][h.id] = { x: h.x, y: h.y }; }); }
    G.forEach((b) => { pos[b.id] = { x: b.x, y: b.y }; });
    S.gR[g.id] = g.R; S.gLaid[g.id] = g.R; delete S.bigSince[g.id]; S.shrunk.add(g.id);
  });
}

// The radius a network needs: room for every host, and for each hypervisor area the whole box round its block.
function roomFor(ms, pad) {
  const by = {};
  ms.forEach((n) => { const k = hvKey(n); if (k) (by[k] = by[k] || []).push(n); });
  const area = ms.reduce((t, n) => t + (hvKey(n) && by[hvKey(n)].length > 1 ? 0 : Math.pow(rad(n) + pad, 2)), 0) +
    Object.values(by).filter((v) => v.length > 1).reduce((t, v) => t + Math.pow(blockR(v) * BOX + 16, 2), 0);
  // two big areas side by side need the network to span both of them, whatever the total area says
  // (the biggest area sits in the middle, the next one beside it: centre gap plus its own radius)
  const br = Object.values(by).filter((v) => v.length > 1).map((v) => blockR(v)).sort((x, y) => y - x);
  const span = br.length > 1 ? (br[0] + br[1]) * BOX + br[1] + 30 : (br.length ? br[0] * BOX + 30 : 0);
  return Math.max(Math.sqrt(area), span);
}

// ---- group by state ---------------------------------------------------------
// Hosts under attack (or attacking), with something unusual, or new stand apart from the normal ones: on a ring
// around them, or each state in a circle of its own. Normal hosts move closer together and give up their names.
const STATES = [['a', '#ff5a5f', 'state.attack'], ['u', '#ffffff', 'state.unusual'], ['w', '#ffd84a', 'state.new'], ['n', '#2fbf71', 'state.normal']];
const FEW = 40, MANY = 30;    // up to FEW normal hosts keep their names; more than MANY new ones at once are a discovery, not news
function stateOf(n, news) { return n.att_out || n.att_in ? 'a' : n.unusual || n.finds ? 'u' : n.new && news ? 'w' : 'n'; }
const nameW = (n) => Math.min(130, Math.max(2 * rad(n) + 24, short(n).length * 6.9 + 10));

function planStates(g, ms) {
  ms.forEach((n) => { n.dense = false; n.out = false; n.panel = 0; });
  if (S.by === 'off' || g.internet) return null;
  if (S.by === 'panels') return planPanels(g, ms);
  const news = ms.filter((n) => n.new).length <= MANY, by = { a: [], u: [], w: [], n: [] };
  ms.forEach((n) => by[stateOf(n, news)].push(n));
  const away = STATES.slice(0, 3).filter(([k]) => by[k].length);
  if (!away.length && by.n.length <= FEW) return null;
  const areas = by.n.some((n) => hvKey(n) && by.n.some((o) => o !== n && hvKey(o) === hvKey(n)));
  if (by.n.length > FEW) by.n.forEach((n) => { n.dense = true; });
  // the order on the ring is the order of arrival, so that a newcomer does not move the others
  away.forEach(([k]) => { by[k].forEach((n) => { n.out = true; if (!S.since[n.ip + k]) S.since[n.ip + k] = ++S.arrived; }); by[k].sort((x, y) => S.since[x.ip + k] - S.since[y.ip + k]); });
  let boxes = null; const dense = by.n.length > FEW, Rc = !by.n.length ? 0 : dense && areas ? (boxes = hvBoxes(g, by.n)).R : areas ? fitAreas(g, by.n) : dense ? Math.max(30, roomFor(by.n, 5) * 1.08 + 6) : Math.max(34, roomFor(by.n, 22));
  const p = { by, dense, areas, boxes, Rc, core: { x: 0, y: 0 }, at: {}, zones: [], R: Rc };
  if (away.length) (S.by === 'ring' ? planRing : planCircles)(p, away);
  p.R = Math.max(40, p.R + (away.length ? 0 : 4));
  return p;
}
// Panels: a network is a rounded rectangle with its hosts in rows. The normal ones come first, then each hypervisor
// with its virtual machines, then what stands apart: attack, unusual, new. A host keeps its cell while it is away.
const CELLS = 60;       // more hosts than this in one panel stand close together, without names
function cellsOf(id, list) {
  const old = S.slots[id] || {}, ips = list.map((n) => n.ip), s = {}, used = new Set(), here = new Set(Object.keys(S.nodes));
  Object.entries(old).forEach(([ip, i]) => { if (here.has(ip)) { s[ip] = i; used.add(i); } });
  const byAddr = (a, b) => a.split('.').reduce((t, v, i) => t || v - b.split('.')[i], 0) || (a < b ? -1 : 1);
  const last = () => Math.max(-1, ...ips.map((ip) => (ip in s ? s[ip] : -1)));
  let i = 0; ips.filter((ip) => !(ip in s)).sort(byAddr).forEach((ip) => { while (used.has(i)) i++; s[ip] = i; used.add(i); });
  if (last() + 1 > ips.length * 1.3 + 4) { Object.keys(s).forEach((ip) => { delete s[ip]; }); ips.sort(byAddr).forEach((ip, k) => { s[ip] = k; }); }      // too many holes
  S.slots[id] = s;
  return { at: s, n: last() + 1 };
}
function planPanels(g, ms) {
  const news = ms.filter((n) => n.new).length <= MANY, by = { a: [], u: [], w: [], n: [] }, hv = {}, parts = [];
  ms.forEach((n) => by[stateOf(n, news)].push(n));
  by.n.forEach((n) => { const k = hvKey(n); if (k) (hv[k] = hv[k] || []).push(n); });
  const heads = {}, boxed = Object.keys(hv).filter((k) => hv[k].length > 1).sort();
  by.n.forEach((n) => { if (n.hv != null && boxed.includes(n.name)) heads[n.name] = n; });
  const plain = by.n.filter((n) => !boxed.includes(hvKey(n)) && heads[n.name] !== n);
  if (plain.length) parts.push({ k: 'n', list: plain });
  boxed.forEach((k) => parts.push({ k: 'h', name: k, list: hv[k], head: heads[k] }));
  STATES.slice(0, 3).forEach(([k]) => { if (by[k].length) { parts.push({ k, list: by[k] }); by[k].forEach((n) => { n.out = true; }); } });
  const top = 26, PAD = 5, SP = 6;
  parts.forEach((q) => {
    q.id = g.id + '|' + q.k + (q.name || ''); q.dense = q.list.length > CELLS;
    const isIp = (n) => short(n).startsWith('..'), said = q.dense ? q.list.filter((n) => !isIp(n) || n.att_out) : [], keep = said.length <= CELLS ? said : [];
    q.list.concat(q.head || []).forEach((n) => { n.dense = q.dense && !keep.includes(n) && n !== q.head; n.panel = n.dense ? 5 : q.k === 'n' || q.k === 'h' ? 6 : 7; });
    // names need wide cells and addresses narrow ones, so among the normal ones each kind has rows of its own
    const kinds = q.dense ? [keep, q.list.filter((n) => !keep.includes(n))] : q.k !== 'n' ? [q.list] : [q.list.filter((n) => !isIp(n)), q.list.filter(isIp)];
    q.subs = kinds.map((list, i) => {
      if (!list.length) return null;
      const c = cellsOf(q.id + '|' + i, list), big = Math.max(...list.map(rad)), tight = list[0].dense;
      return { list, at: c.at, n: c.n, big, ch: tight ? 2 * big + 7 : 2 * big + (q.k === 'a' ? 46 : 19),      // a serious attacker wears two rings above its name
        cw: tight ? 2 * big + 7 : Math.max(2 * big + (q.k === 'a' ? 30 : 12), ...list.map((n) => short(n).length * 6.3 + 10)) };
    }).filter(Boolean);
    q.cw = Math.max(...q.subs.map((t) => t.cw)); q.cells = q.subs.reduce((t, u) => t + u.n * u.cw, 0); q.ch = Math.max(...q.subs.map((t) => t.ch));
    const title = q.k === 'h' ? (q.name.length + 20) * 6.4 + 40 : 84;
    q.min = Math.max(title, q.cw + 2 * PAD);
  });
  const inner = (u, w) => Math.max(1, Math.floor((w - 2 * PAD + 0.01) / u.cw));
  const high = (q, w) => top + q.subs.reduce((t, u) => t + Math.ceil(u.n / inner(u, w)) * u.ch, 0) + 4;
  const lines = (W) => {      // rows of panels; the last ones of a row share what is left of the width
    const out = []; let i = 0, H = SP;
    const natural = (q) => (q.k === 'n' ? W : Math.max(q.min, Math.min(W, Math.min(q.cells, Math.max(2 * q.cw, Math.sqrt(q.cells * q.ch * 2.6))) + 2 * PAD)));
    while (i < parts.length) {
      const row = [parts[i]]; let w = natural(parts[i]);
      while (i + row.length < parts.length && parts[i].k !== 'n' && w + SP + natural(parts[i + row.length]) <= W) { w += SP + natural(parts[i + row.length]); row.push(parts[i + row.length]); }
      const more = (W - w) / row.length, h = Math.max(...row.map((q) => high(q, natural(q) + more)));
      out.push({ h, qs: row.map((q) => ({ q, w: natural(q) + more })) }); H += h + SP; i += row.length;
    }
    return { out, H };
  };
  // the width that takes the least room, wide rather than tall; the same as before unless that has become quite wrong
  const min = Math.max(g.id.length * 7.9 - 8, ...parts.map((q) => q.min)), longest = Math.max(min, ...parts.map((q) => q.cells + 2 * PAD));
  const score = (W) => { const h = lines(W).H + 30; return (W + 2 * SP + SPACE) * (h + SPACE) * (1 + 0.2 * Math.abs(Math.log(W / h / 1.5))); };
  let W = min, least = Infinity; const was = S.cols[g.id];
  for (let w = min; w < Math.min(longest, 1600) + 6; w += 6) { const c = score(w); if (c < least) { least = c; W = w; } }
  if (was && was >= min - 0.5 && score(was) < least * 1.3) W = was;
  S.cols[g.id] = W;
  const p = { box: true, by, at: {}, zones: [] }; let y = SP;
  lines(W).out.forEach(({ h, qs }) => {
    let x = SP;
    qs.forEach(({ q, w }) => {
      let down = y + top;
      q.subs.forEach((u) => {
        const cols = inner(u, w), step = Math.min(u.cw * 1.25, (w - 2 * PAD) / cols);      // a few hosts in a wide panel stay together
        u.list.forEach((n) => { const c = u.at[n.ip]; p.at[n.ip] = { x: x + PAD + (c % cols + 0.5) * step, y: down + Math.floor(c / cols) * u.ch + u.big + (q.k === 'a' && !u.list[0].dense ? 14 : 2) }; });
        down += Math.ceil(u.n / cols) * u.ch;
      });
      if (q.head) p.at[q.head.ip] = { x: x + 20, y: y + 16 };
      p.zones.push({ k: q.k, x, y, w, h, ips: q.list.map((n) => n.ip), name: q.name, head: q.head });
      x += w + SP;
    });
    y += h + SP;
  });
  p.hw = W / 2 + SP; p.hh = y / 2; p.R = Math.sqrt(p.hw * p.hh);
  return p;
}
// Panels: a site with a few networks talks to dozens of addresses on the Internet, most of them of the same few
// providers. Equal names, and addresses without a name in one /16, become one entry with a count. What deserves a look
// of its own stays alone: attackers, the attacked, unusual, new, own services, addresses people sign in from.
function shape(d) {
  if (!inPanels()) return d;
  const inet = new Set(d.groups.filter((g) => g.internet).map((g) => g.id)), by = {}, to = {}, v4 = /^\d+(\.\d+){3}$/;
  d.nodes.forEach((n) => {
    if (!inet.has(n.g) || n.m365 || n.agg || n.att_in || n.att_out || n.unusual || n.finds || n.probs || n.new || n.svc || n.role || n.own || n.signs || n.ip === S.sel) return;
    const l = label(n), k = v4.test(l) ? l.split('.').slice(0, 2).join('.') + '.x.x' : l;
    (by[k] = by[k] || []).push(n);
  });
  const nodes = [];
  Object.entries(by).forEach(([k, ms]) => {
    if (ms.length < 2) return;
    ms.sort((a, b) => b.bytes - a.bytes); const ip = 'many:' + k; ms.forEach((n) => { to[n.ip] = ip; });
    const sum = (f) => ms.reduce((t, n) => t + (n[f] || 0), 0);
    nodes.push(Object.assign({}, ms[0], { ip, name: k + ' ×' + ms.length, rdns: '', mac: '', many: ms, conns: sum('conns'), bytes: sum('bytes'), first_seen: 0 }));
  });
  if (!nodes.length) return d;
  const edges = {};
  d.edges.forEach((e) => {
    const a = to[e.a] || e.a, b = to[e.b] || e.b, k = a + '|' + b;
    if (a === e.a && b === e.b) { edges[k + '|'] = e; return; }
    const x = edges[k];
    if (!x) { edges[k] = Object.assign({}, e, { a, b, ports: Object.assign({}, e.ports), bytes: Object.assign({}, e.bytes), protos: Object.assign({}, e.protos) }); return; }
    [['ports', e.ports], ['bytes', e.bytes]].forEach(([f, v]) => Object.entries(v).forEach(([p, c]) => { x[f][p] = (x[f][p] || 0) + c; }));
    Object.entries(e.protos || {}).forEach(([p, v]) => { x.protos[p] = [...new Set((x.protos[p] || []).concat(v))]; });
    x.age_min = Math.min(x.age_min, e.age_min); x.mon = x.mon && e.mon;
  });
  return Object.assign({}, d, { nodes: d.nodes.filter((n) => !to[n.ip]).concat(nodes), edges: Object.values(edges) });
}
// The hosts of the Internet stand in columns with their names beside them, and the cloud is drawn round them;
// cloud services have rows of their own above.
const ringOf = (n) => (n.att_out && n.lvl_out > 2 ? (n.lvl_out > 3 ? 13 : 8) : n.svc || n.role || n.many ? 5 : 1);      // what is drawn round the circle
function planInternet(g, ms) {
  const ts = ms.filter((n) => n.m365).sort((a, b) => a.name.localeCompare(b.name)), list = ms.filter((n) => !n.m365);
  list.forEach((n) => { n.panel = 7; });
  const c = cellsOf(g.id, list), big = Math.max(7, ...list.map((n) => rad(n) + ringOf(n))), was = S.cols[g.id];
  const sizes = list.map((n) => rad(n) + ringOf(n)).concat(7, 7).sort((x, y) => y - x), ch = sizes[0] + sizes[1] + 7;      // one attacker with its rings does not space out all the rows
  const tw = Math.max(100, ...ts.map((n) => label(n).length * 6.7 + 16)), row = TEN_ROW + 6;
  const text = (n) => (n.agg ? NOX.t('graph.inet_other') : label(n)).length + (n.signers ? 5 : 0);
  const build = (cols) => {
    const w = Array(cols).fill(0); list.forEach((n) => { const i = c.at[n.ip] % cols; w[i] = Math.max(w[i], Math.ceil((2 * big + text(n) * 6.7 + 22) / 10) * 10); });
    if (was && was.cols === cols) was.w.forEach((v, i) => { w[i] = Math.max(w[i], v); });      // columns do not get narrower again: everything beside them would move
    const W = Math.max(w.reduce((t, v) => t + v, 0), ts.length ? tw : 0), per = Math.max(1, Math.floor(W / tw)), top = Math.ceil(ts.length / per) * row, H = top + Math.ceil(c.n / cols) * ch;
    const hw = Math.max(110, W / 2 + 4), hh = Math.max(45, H / 2 + 8);
    return { cols, w, W, per, top, H, hw, hh, k: (hw + 45) * (hh + 45) * (1 + 0.25 * Math.abs(Math.log(hw / hh / 1.5))) };
  };
  let p = null; for (let i = 1; i <= Math.max(1, c.n); i++) { const q = build(i); if (!p || q.k < p.k) p = q; }
  if (was) { const q = build(was.cols); if (q.k < p.k * 1.25) p = q; }
  S.cols[g.id] = { cols: p.cols, w: p.w };
  return Object.assign(p, { ts, tw, row, list, at: c.at, ch, big, R: Math.sqrt(p.hw * p.hh) });
}
function placeInternet(g) {
  const p = g.net, cx = g.x - g.hw + p.hw, y0 = g.y - g.hh + p.hh - p.H / 2, x0 = cx - p.w.reduce((t, v) => t + v, 0) / 2;
  p.ts.forEach((n, i) => { const line = Math.floor(i / p.per), inRow = Math.min(p.per, p.ts.length - line * p.per); n.x = cx + (i % p.per - (inRow - 1) / 2) * p.tw; n.y = y0 + line * p.row + 16; });
  p.list.forEach((n) => { const i = p.at[n.ip], col = i % p.cols; n.col = col; n.x = x0 + p.w.slice(0, col).reduce((t, v) => t + v, 0) + p.big + 6; n.y = y0 + p.top + Math.floor(i / p.cols) * p.ch + p.big + 2; });
}
// the middle and the radius of the smallest circle round all of these
function around(C) {
  let mx = 0, my = 0;
  for (let i = 1; i < 400; i++) { const f = C.reduce((a, b) => (Math.hypot(b.x - mx, b.y - my) + b.r > Math.hypot(a.x - mx, a.y - my) + a.r ? b : a)); mx += (f.x - mx) / (i + 1); my += (f.y - my) / (i + 1); }
  return { x: mx, y: my, r: Math.max(...C.map((c) => Math.hypot(c.x - mx, c.y - my) + c.r)) };
}
// How much room hosts and the boxes of several hypervisors need together cannot be told from their areas: three small
// boxes leave much more unused than one big one. So it is tried out, from tight to wide, until nothing overlaps.
function fitAreas(g, list) {
  const key = list.map((n) => n.ip + hvKey(n)).sort().join(), size = list.reduce((t, n) => t + rad(n) * rad(n), 0);
  const was = S.fit[g.id];
  if (was && was.key === key && size < was.size * 1.15 && size > was.size * 0.6) return was.R;
  const rel = S.rel, blocks = S.blocks; let R = Math.max(40, roomFor(list, 6));
  for (let i = 0; i < 24; i++, R *= 1.07) {
    S.rel = {}; S.blocks = {};
    const ms = list.map((n) => Object.assign({}, n));
    layoutWithAreas({ id: '#', x: 0, y: 0, Rm: R }, ms, true);
    const bl = Object.entries(S.blocks['#']), out = ms.filter((n) => !bl.some(([k]) => k === hvKey(n)));
    if (bl.every(([, b]) => Math.hypot(b.dx, b.dy) + b.r * 1.2 <= R + 8) &&
        out.every((n) => bl.every(([, b]) => Math.hypot(n.x - b.dx, n.y - b.dy) >= b.r * BOX + rad(n) + 2)) &&
        ms.every((n, k) => ms.every((o, j) => j <= k || Math.hypot(o.x - n.x, o.y - n.y) >= rad(o) + rad(n) + 2))) break;
  }
  S.rel = rel; S.blocks = blocks;
  if (was && was.R > R && was.R < R * 1.3) R = was.R;          // a little too wide is better than everybody moving
  S.fit[g.id] = { key, size, R };
  return R;
}
function planRing(p, away) {
  const items = away.flatMap(([k]) => p.by[k].map((n) => ({ n, k, w: nameW(n) }))), big = Math.max(...items.map((i) => rad(i.n)));
  let r = Math.max(p.Rc + big + 30, items.length > 1 ? 62 : p.Rc ? 0 : 1), i = 0;
  while (i < items.length) {
    const rest = items.slice(i), segs = (l) => l.filter((x, k) => !k || x.k !== l[k - 1].k).length, use = (l) => l.reduce((t, x) => t + x.w, 0) + segs(l) * 34;
    if (use(rest) > 2 * Math.PI * r && use(rest) <= 2 * Math.PI * (r + 90)) r = use(rest) / (2 * Math.PI);     // a little wider is better than a second ring
    let row = rest; while (row.length > 1 && use(row) > 2 * Math.PI * r + 1) row = row.slice(0, -1);
    const full = 2 * Math.PI * r, sum = row.reduce((t, x) => t + x.w, 0), loose = Math.min(1.3, (full - segs(row) * 34) / sum), round = sum * loose + segs(row) * 60 > full * 0.7;
    const gap = round ? (full - sum * loose) / segs(row) : 60;        // a few stay together at the top, many go all the way round
    let at = 0; const parts = [];
    row.forEach((x, k) => {
      if (!k || x.k !== row[k - 1].k) { at += k ? gap : 0; parts.push({ k: x.k, from: at, ips: [] }); }
      x.s = at + x.w * loose / 2; at += x.w * loose; const s = parts[parts.length - 1]; s.to = at; s.ips.push(x.n.ip);
    });
    const turn = -Math.PI / 2 - (round ? (parts[0].from + parts[0].to) / 2 : at / 2) / r;
    row.forEach((x) => { const a = turn + x.s / r; p.at[x.n.ip] = { x: Math.cos(a) * r, y: Math.sin(a) * r }; });
    parts.forEach((s) => p.zones.push({ k: s.k, r, a0: turn + s.from / r, a1: turn + s.to / r, ips: s.ips, off: big }));
    i += row.length; r += 2 * big + 58;
  }
  // the network is the smallest circle round all of it, so a single host set apart does not double its size
  const m = around([{ x: 0, y: 0, r: p.Rc + 10 }].concat(items.map((i) => ({ x: p.at[i.n.ip].x, y: p.at[i.n.ip].y, r: Math.max(rad(i.n) + 48, i.w / 2 + 6) }))));
  p.R = m.r; p.core = { x: -m.x, y: -m.y };
  Object.values(p.at).forEach((s) => { s.x -= m.x; s.y -= m.y; });
  p.zones.forEach((z) => { z.x = -m.x; z.y = -m.y; });
}
function planCircles(p, away) {
  const C = [];
  if (p.Rc) C.push({ k: 'n', r: p.Rc + 20, dir: 0, down: 8, ips: p.by.n.map((n) => n.ip) });
  away.forEach(([k]) => {
    const l = p.by[k], big = Math.max(...l.map(rad)), w = Math.max(...l.map(nameW)), h = 2 * big + 32, cols = Math.max(1, Math.round(Math.sqrt(l.length * h / w * 1.3))), rows = Math.ceil(l.length / cols), spots = {};
    let far = 0;
    l.forEach((n, i) => {
      const row = Math.floor(i / cols), inRow = Math.min(cols, l.length - row * cols), x = (i % cols - (inRow - 1) / 2) * w, y = (row - (rows - 1) / 2) * h;
      spots[n.ip] = { x, y }; far = Math.max(far, Math.hypot(Math.abs(x) + w * 0.3, y));
    });
    C.push({ k, r: Math.max(54, far + big + 24), dir: { a: -0.96, u: 0.09, w: 1.1 }[k], down: 6, ips: l.map((n) => n.ip), spots });
  });
  const done = [];
  C.forEach((c) => {
    for (let t = 0; t < 9000; t += 4) { c.x = Math.cos(c.dir) * t; c.y = Math.sin(c.dir) * t; if (done.every((o) => Math.hypot(o.x - c.x, o.y - c.y) >= o.r + c.r + 10)) break; }
    done.push(c);
  });
  const m = around(C);
  C.forEach((c) => {
    c.x -= m.x; c.y -= m.y;
    if (c.k === 'n') p.core = { x: c.x, y: c.y + c.down };
    else Object.entries(c.spots).forEach(([ip, s]) => { p.at[ip] = { x: c.x + s.x, y: c.y + s.y + c.down - 4 }; });
    p.zones.push({ k: c.k, x: c.x, y: c.y, circle: c.r, ips: c.ips });
  });
  p.R = m.r + 14;
}
// Many normal hosts and hypervisors: each hypervisor is a box with its virtual machines in rows, the boxes stand side by
// side in the middle, and the other hosts close around them.
function hvBoxes(g, list) {
  const hv = {}; list.forEach((n) => { const k = hvKey(n); if (k) (hv[k] = hv[k] || []).push(n); });
  const B = Object.keys(hv).filter((k) => hv[k].length > 1).sort().map((k) => {
    const c = cellsOf(g.id + '|b' + k, hv[k]), cell = Math.max(24, 2 * Math.max(...hv[k].map(rad)) + 8), cols = Math.max(3, Math.ceil(Math.sqrt(c.n * 1.6)));
    return { k, at: c.at, cell, cols, w: cols * cell + 12, h: Math.ceil(c.n / cols) * cell + 24 };
  });
  const p = packBoxes(B, [], 1), b = boundsOf(p.at), mx = (b.x0 + b.x1) / 2, my = (b.y0 + b.y1) / 2, spots = {};
  B.forEach((x, i) => {
    x.x = p.at[i].x0 - mx; x.y = p.at[i].y0 - my;
    hv[x.k].forEach((n) => { const c = x.at[n.ip]; spots[n.ip] = { x: x.x + 6 + (c % x.cols + 0.5) * x.cell, y: x.y + 18 + (Math.floor(c / x.cols) + 0.5) * x.cell }; });
    const head = list.find((n) => n.hv != null && n.name === x.k); if (head) spots[head.ip] = { x: x.x + 14, y: x.y };
  });
  const rest = list.filter((n) => !spots[n.ip]), far = Math.max(...B.map((x) => Math.hypot(Math.max(-x.x, x.x + x.w), Math.max(-x.y, x.y + x.h))));
  // boxes with a little air around them, and the round hosts; a ring round them when the boxes alone are as wide
  const area = Math.pow(roomFor(rest.map((n) => Object.assign({}, n, { runs_on: '' })), 5), 2) * 1.2 + B.reduce((t, x) => t + (x.w + 16) * (x.h + 16), 0) / Math.PI * 1.12;
  return { list: B, spots, R: Math.max(40, far + 8, Math.sqrt(area) + 6) };
}
function layoutStates(g, ms, E, full) {
  if (g.plan.box) { ms.forEach((n) => { const s = g.plan.at[n.ip]; n.x = g.x - g.hw + s.x; n.y = g.y - g.hh + s.y; }); return; }
  const p = g.plan, list = p.by.n, core = Object.assign({}, g, { x: g.x + p.core.x, y: g.y + p.core.y, R: p.Rc, Rm: p.Rc + (p.dense ? 10 : 0) });
  if (p.dense) {      // close together, each on the place it has had, also after a time on the ring
    // neighbours are looked up in squares of 32: no host here is wider than one, so nine squares are enough
    const cells = new Map(), lim = (n) => Math.max(4, p.Rc - rad(n) - 2), sq = (v) => Math.floor(v / 32), done = new Set();
    const free = (n, x, y, gap) => {
      let best = 1e9;
      for (let i = sq(x) - 1; i <= sq(x) + 1; i++) for (let j = sq(y) - 1; j <= sq(y) + 1; j++) for (const o of cells.get(i + ',' + j) || []) best = Math.min(best, Math.hypot(o.x - x, o.y - y) - rad(o) - rad(n));
      if (p.boxes) for (const b of p.boxes.list) { const dx = Math.max(b.x - (x - core.x), x - core.x - b.x - b.w, 0), dy = Math.max(b.y - 8 - (y - core.y), y - core.y - b.y - b.h, 0); best = Math.min(best, dx || dy ? Math.hypot(dx, dy) - rad(n) : -rad(n) * 2); }
      return best - gap;
    };
    const put = (n, x, y) => { n.x = x; n.y = y; done.add(n); const k = sq(x) + ',' + sq(y); if (!cells.has(k)) cells.set(k, []); cells.get(k).push(n); };
    if (p.boxes) list.forEach((n) => { const c = p.boxes.spots[n.ip]; if (c) { n.x = core.x + c.x; n.y = core.y + c.y; done.add(n); } });
    list.forEach((n) => {
      if (done.has(n)) return;
      const c = S.core[n.ip]; if (full || !c || c.g !== g.id) return;
      const x = core.x + c.dx, y = core.y + c.dy;
      if (Math.hypot(c.dx, c.dy) <= lim(n) + 14 && free(n, x, y, 1.5) >= 0) put(n, x, y);
    });
    // from the middle outwards, big ones first; what was full for the last one is hardly free for the next
    const N = 80 + list.length * 5, wide = p.Rc - 7; let from = 0;
    list.filter((n) => !done.has(n)).sort((a, b) => rad(b) - rad(a)).forEach((n) => {
      let at = { x: core.x, y: core.y }, room = -1e9;
      for (let i = 0; i < N; i++) {
        const k = (i + from) % N, a = k * 2.39996, r = Math.sqrt((k + 0.5) / N) * wide; if (r > lim(n) + 3) continue;
        const x = core.x + Math.cos(a) * r, y = core.y + Math.sin(a) * r, f = free(n, x, y, 4);
        if (f > room) { room = f; at = { x, y }; } if (f >= 0) { from = Math.max(0, k - 60); break; }
      }
      put(n, at.x, at.y);
      S.core[n.ip] = { g: g.id, dx: n.x - core.x, dy: n.y - core.y };
    });
  } else if (list.length) {
    const own = new Set(list.map((n) => n.ip));
    layoutMembers(core, list, E.filter((e) => own.has(e.a) && own.has(e.b)), full);
  }
  ms.forEach((n) => { const s = p.at[n.ip]; if (s) { n.x = g.x + s.x; n.y = g.y + s.y; } });
}
// the line or circle that holds a state together, with its name and how many hosts of it are shown
function stateZones(vis) {
  let under = '', over = '';
  Object.values(S.groups).forEach((g) => {
    if (!g.plan || !inPick(g.id)) return;
    const total = {}; g.plan.zones.forEach((z) => { total[z.k] = (total[z.k] || 0) + z.ips.filter((ip) => vis.has(ip)).length; });
    const said = new Set();
    g.plan.zones.forEach((z) => {
      if (!z.ips.some((ip) => vis.has(ip))) return;
      if (z.w) {
        const st = STATES.find((s) => s[0] === z.k), c = st ? st[1] : '#8aa2c8', x = g.x - g.hw + z.x, y = g.y - g.hh + z.y, h = (S.data.hypervisors || []).find((v) => v.name === z.name) || {};
        const text = st ? NOX.t(st[2]) + ' · ' + total[z.k] : [z.name, h.platform, NOX.t('graph.vms_n', { n: h.vms || z.ips.length })].filter(Boolean).join(' · ');
        under += `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${z.w.toFixed(1)}" height="${z.h.toFixed(1)}" rx="11" fill="${st ? c : '#223252'}" fill-opacity="${st ? 0.05 : 0.9}" stroke="${c}" stroke-opacity="0.5" pointer-events="none"/>`;
        over += `<text x="${(x + (z.head && vis.has(z.head.ip) ? 36 : 12)).toFixed(1)}" y="${(y + 20).toFixed(1)}" font-size="13" font-weight="600" fill="${st ? c : '#d8e1ec'}" stroke="#0b111a" stroke-width="4" paint-order="stroke" pointer-events="none">${NOX.esc(text)}</text>`;
        if (z.head) S.areaOf[z.head.ip] = true;
        return;
      }
      const [, col, key] = STATES.find((s) => s[0] === z.k);
      let x, y;
      if (z.circle) {
        x = g.x + z.x; y = g.y + z.y - z.circle + 18;
        under += `<circle cx="${x.toFixed(1)}" cy="${(g.y + z.y).toFixed(1)}" r="${z.circle.toFixed(1)}" fill="${col}" fill-opacity="0.05" stroke="${col}" stroke-opacity="0.4" pointer-events="none"/>`;
      } else {
        const zx = g.x + z.x, zy = g.y + z.y, P = (a, r) => `${(zx + Math.cos(a) * r).toFixed(1)} ${(zy + Math.sin(a) * r).toFixed(1)}`, m = (z.a0 + z.a1) / 2, up = Math.sin(m);
        const whole = z.a1 - z.a0 > 6.1;
        under += whole ? `<circle cx="${zx.toFixed(1)}" cy="${zy.toFixed(1)}" r="${z.r.toFixed(1)}" fill="none" stroke="${col}" stroke-opacity="0.35" stroke-width="2" pointer-events="none"/>`
          : `<path d="M${P(z.a0, z.r)} A${z.r.toFixed(1)} ${z.r.toFixed(1)} 0 ${z.a1 - z.a0 > Math.PI ? 1 : 0} 1 ${P(z.a1, z.r)}" fill="none" stroke="${col}" stroke-opacity="0.35" stroke-width="2" pointer-events="none"/>`;
        // outside the ring at the top and the bottom; at the sides above the host, because names stand below hosts
        const n = S.nodes[z.ips[(z.ips.length - 1) >> 1]], far = z.r + z.off + (up > 0 ? 38 : 24);
        if (up > -0.9 && up < 0.85 && n) { x = n.x; y = n.y - rad(n) - 17; } else { x = zx + Math.cos(m) * far; y = zy + up * far + 4; }
      }
      if (said.has(z.k)) return; said.add(z.k);
      over += `<text x="${x.toFixed(1)}" y="${y.toFixed(1)}" text-anchor="middle" font-size="13" font-weight="600" fill="${col}" stroke="#0b111a" stroke-width="4" paint-order="stroke" pointer-events="none">${NOX.esc(NOX.t(key))} · ${total[z.k]}</text>`;
    });
  });
  return [under, over];
}

function prepare(full) {
  const d = S.data;
  S.nodes = {}; d.nodes.forEach((n) => { S.nodes[n.ip] = n; n.col = null; });
  S.maxC = Math.max(1, ...d.nodes.map((n) => (n.many ? 0 : n.conns || 0)));
  const G = d.groups.filter((g) => d.nodes.some((n) => n.g === g.id)).map((g) => Object.assign({}, g));
  G.forEach((g) => {
    const ms = d.nodes.filter((n) => n.g === g.id); ms.forEach((n) => { n.pub = !!g.internet; });
    g.plan = planStates(g, ms);
    g.R = g.plan ? g.plan.R : Math.max(40, roomFor(ms, 22)) * (g.internet ? 1.4 : 1);
    if (g.internet && inPanels()) { g.net = planInternet(g, ms); g.R = g.net.R; } else if (ms.some((n) => n.m365)) g.R += tenantRows(g, ms).rows * TEN_ROW * 0.7;
    g.Rneed = g.R;
    if (!full && S.gR && S.gR[g.id]) g.R = Math.max(g.R, S.gR[g.id]);
    // the Internet cloud is wider than the circle its hosts sit in: keep other groups clear of it
    g.Rm = g.internet ? g.R / 1.4 : g.R;
  });
  G.forEach((g) => {      // boxes keep the size they have had, like circles
    g.need = g.net || (g.plan && g.plan.box && g.plan); if (!g.need) return;
    const was = (!full && S.gB[g.id]) || [0, 0]; g.hw = Math.max(g.need.hw, was[0]); g.hh = Math.max(g.need.hh, was[1]);
    if (was[0]) { g.dx = g.hw - was[0]; g.dy = g.hh - was[1]; }      // grows to the right and down: its hosts stay where they are
    g.Rneed = Math.sqrt(g.need.hw * g.need.hh); g.R = g.Rm = Math.sqrt(g.hw * g.hh);
  });
  S.gB = {}; G.forEach((g) => { if (g.hw) S.gB[g.id] = [g.hw, g.hh]; });
  S.gR = {}; G.forEach((g) => { S.gR[g.id] = g.R; });
  const key = G.map((g) => g.id).join(',');
  // groups that have grown push their neighbours aside; otherwise groups stay where they are
  S.gLaid = S.gLaid || {};
  const grown = G.some((g) => S.gLaid[g.id] && g.R > S.gLaid[g.id] * 1.2);
  const rt = S.routed && routing(), pos = rt ? S.gposR : S.gpos;
  const rkey = rt ? 'R' + rt.routers.map((r) => r.id + '=' + r.site).sort().join(',') : '';
  const regroup = full || (grown && !rt) || key + rkey !== S.groupsKey || G.some((g) => !pos[g.id]);
  S.groupsKey = key + rkey;
  G.forEach((g) => { const q = pos[g.id]; if (q && (g.dx || g.dy)) { q.x += g.dx; q.y += g.dy; } });
  // networks named, hidden or shown again in Settings: lay the groups out anew, so no hole is left
  const netsChanged = S.netsKey !== undefined && d.nets_key !== S.netsKey;
  S.netsKey = d.nets_key;
  const primChanged = S.primKey !== undefined && d.primary !== S.primKey;
  S.primKey = d.primary;
  if (rt && (regroup || netsChanged || primChanged)) layoutRouted(G, rt, pos, full || netsChanged || primChanged || !pos['#hubs'] || (S.rkey !== undefined && S.rkey !== rkey));
  else if (regroup || netsChanged || primChanged) layoutGroups(G, d.edges, full || netsChanged || primChanged || Object.keys(pos).filter((k) => k[0] !== '#').length === 0, pos);
  else { G.forEach((g) => { g.x = pos[g.id].x; g.y = pos[g.id].y; }); makeRoom(G, rt, pos); }
  if (regroup || netsChanged || primChanged) G.forEach((g) => { S.gLaid[g.id] = g.R; });
  S.rkey = rkey;
  shrinkGroups(G, full);
  S.hvKeys = S.hvKeys || {};
  G.forEach((g) => {
    const ms = d.nodes.filter((n) => n.g === g.id);
    const key = ms.filter((n) => hvKey(n)).map((n) => n.ip + '>' + hvKey(n)).sort().join(',');
    const changed = S.hvKeys[g.id] !== undefined && S.hvKeys[g.id] !== key;   // a hypervisor was marked: re-arrange this network
    S.hvKeys[g.id] = key;
    if (g.net) { placeInternet(g); return; }
    (g.plan ? layoutStates : ms.some((n) => n.m365) ? layoutInternet : layoutMembers)(g, ms, d.edges, full || changed);
  });
  S.shrunk = new Set();
  S.groups = {}; G.forEach((g) => { S.groups[g.id] = g; });
  placeHubs(G);
  if (G.length) {
    const hubs = S.routed ? Object.values(S.hubs) : [];
    const xs = G.flatMap((g) => (g.internet ? [boxOf(g).x0, boxOf(g).x1] : [g.x - halfW(g), g.x + halfW(g)])).concat(hubs.flatMap((h) => [h.x - 60, h.x + 60]));
    const ys = G.flatMap((g) => g.internet ? [boxOf(g).y0, boxOf(g).y1] : [g.y - halfH(g) - (g.site ? 72 : 38), g.y + halfH(g) + (g.site ? 18 : 0)]).concat(hubs.flatMap((h) => [h.y - 30, h.y + 40]));
    S.vb = { x: Math.min(...xs) - 34, y: Math.min(...ys) - 20, w: Math.max(...xs) - Math.min(...xs) + 68, h: Math.max(...ys) - Math.min(...ys) + (inPanels() ? 84 : 48) };      // Panels: room for the line of help below
  }
  savePos();
}

// ---- drawing --------------------------------------------------------------
function colors(n) {
  if (n.quiet) return { c0: '#4a586b', c1: '#5a697e', c2: '#6d7d94', mid: '60%', ring: '#8b9ab0', w: 1.5 };      // a tenant nobody signed in to in this period
  const Gr = '#2fbf71', Gd = '#1f7a4c', o = n.att_out ? n.lvl_out || 2 : 0, v = n.att_in ? n.lvl_in || 2 : 0;
  const ring = v ? LEVEL[v] : (o ? LEVEL_RIM[o] : '#7ee0a8'), w = v ? 4 : 1.5;     // attacked: a thick rim in the level's colour
  if (o) return { c0: LEVEL[o], c1: LEVEL[o], c2: LEVEL[o], mid: '60%', ring, w };
  return { c0: Gd, c1: '#27a061', c2: Gr, mid: '60%', ring, w };
}
// confirmed and serious attackers differ by shape too, not only by colour
function levelMark(n, r) {
  const o = n.att_out ? n.lvl_out || 2 : 0; if (o < 3) return '';
  const c = (d, col, w) => `<circle cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="${(r + d).toFixed(1)}" fill="none" stroke="${col}" stroke-width="${w}"/>`;
  return c(6, LEVEL[o], 4) + (o > 3 ? c(12, '#ffffff', 2) : '') +
    `<text x="${n.x.toFixed(1)}" y="${(n.y + r * 0.55).toFixed(1)}" text-anchor="middle" font-size="${(r * 1.6).toFixed(1)}" font-weight="700" fill="#fff" pointer-events="none">!</text>`;
}

// the drop-down picks a network, or a whole site ("site:Name"); null = everything
function inPick(gid) {
  if (S.group === 'all') return true;
  return S.group.startsWith('site:') ? ((S.data.groups.find((x) => x.id === gid) || {}).site || '') === S.group.slice(5) : gid === S.group;
}
// a tenant belongs to its site, although it is drawn in the Internet
function picked(n) { return inPick(n.g) || (n.site && S.group === 'site:' + n.site); }
function visibleEdges() {
  const g = S.group !== 'all';
  return S.data.edges.filter((e) => (!S.onlyAtt || e.attack > 0) && (S.showMon || !e.mon || e.attack > 0) &&
    (!S.onlyNew || e.attack > 0 || (e.unusual || []).length > 0) &&
    (!g || picked(S.nodes[e.a]) || picked(S.nodes[e.b])) && (e.attack > 0 || Object.keys(edgeCats(e)).length > 0));
}

// Search box: words narrow down, a comma separates alternatives ("web 230., pc-anna"). A complete IPv4 address
// matches only itself; anything else matches as a part of the name, address, DNS name, service, network or MAC.
function matches() {
  const alts = S.q.toLowerCase().split(',').map((a) => a.trim().split(/\s+/).filter(Boolean)).filter((a) => a.length);
  if (!alts.length || !S.data) return null;
  const full = /^\d{1,3}(\.\d{1,3}){3}$/, out = new Map();   // address -> null, or the ports of the service that was found
  S.data.nodes.forEach((n) => {
    const svc = n.svc || [], own = svc.length && n.name.startsWith(svc[0]) ? '' : n.name;
    const base = [n.many ? '' : n.ip, own, n.rdns, n.mac, n.runs_on, n.vm, (S.groups[n.g] || {}).label].concat((n.many || []).flatMap((m) => [m.ip, m.rdns])), hit = (list) => {
      const text = list.filter(Boolean).join('\n').toLowerCase();
      return alts.some((ws) => ws.every((w) => (full.test(w) ? n.ip === w || (n.many || []).some((m) => m.ip === w) : text.includes(w))));
    };
    if (hit(base)) out.set(n.ip, null);
    else if (hit(base.concat(svc))) out.set(n.ip, n.svc_ports);   // found as a service: only that service's traffic
  });
  return out;
}

function render() {
  const esc = NOX.esc, d = S.data, E = visibleEdges(), g = S.group !== 'all';
  const found = matches();
  const vis = new Set(); E.forEach((e) => { vis.add(e.a); vis.add(e.b); });
  // without a line, but still worth seeing: attackers whose targets do not exist, unusual logs, new hosts
  d.nodes.forEach((n) => { if ((n.att_out || (!S.onlyAtt && (n.new || n.finds || n.probs))) && picked(n)) vis.add(n.ip); });
  if (!S.onlyAtt && !S.onlyNew && !S.hideCats.has(NOX.SIGNINS)) d.nodes.forEach((n) => { if (n.quiet && picked(n)) vis.add(n.ip); });
  if (S.sel && S.nodes[S.sel]) vis.add(S.sel);
  if (found) [...found.keys()].forEach((ip) => { if (picked(S.nodes[ip])) vis.add(ip); else found.delete(ip); });
  $('findInfo').textContent = found ? NOX.t('graph.find_n', { n: found.size }) : '';
  const focus = S.hover || S.sel;   // pointing at a host shows all of it, whatever the search says
  // which lines stand out, and with which traffic; null = no search, nothing pointed at
  const lit = focus ? (e) => (e.a === focus || e.b === focus ? edgeCats(e) : null) : found && ((e) => {
    let all = false, ports = [];
    [e.a, e.b].forEach((ip) => { if (found.has(ip)) { const p = found.get(ip); if (p) ports = ports.concat(p); else all = true; } });
    if (all) return edgeCats(e);
    const c = ports.length ? edgeCats(e, ports) : {}; return Object.keys(c).length ? c : null;
  });
  const near = new Set(); if (!focus && found) E.forEach((e) => { if (lit(e)) { near.add(e.a); near.add(e.b); } });
  const neigh = new Set(); if (focus) E.forEach((e) => { if (e.a === focus) neigh.add(e.b); if (e.b === focus) neigh.add(e.a); });
  let out = '<defs><pattern id="grid" width="24" height="24" patternUnits="userSpaceOnUse"><circle cx="1" cy="1" r="1" fill="#1a2433"/></pattern></defs>';
  out += `<rect x="${S.vb.x - S.vb.w * 2}" y="${S.vb.y - S.vb.h * 2}" width="${S.vb.w * 5}" height="${S.vb.h * 5}" fill="url(#grid)" data-bg="1"/><!--sites-->`;
  Object.values(S.groups).forEach((c) => {
    if (!inPick(c.id)) return;
    out += c.internet ? `<path data-gcircle="${esc(c.id)}" d="${cloudPath(c)}" fill="#1d2e52" fill-opacity="0.85" stroke="#5f82bd" stroke-width="1.5" stroke-dasharray="4 5"/>` : c.hw ?
      `<rect data-gcircle="${esc(c.id)}" x="${(c.x - c.hw).toFixed(1)}" y="${(c.y - c.hh).toFixed(1)}" width="${(2 * c.hw).toFixed(1)}" height="${(2 * c.hh).toFixed(1)}" rx="18" fill="#18243a" fill-opacity="0.8" stroke="#3a4f6b" stroke-dasharray="3 6"/>` :
      `<circle data-gcircle="${esc(c.id)}" cx="${c.x.toFixed(1)}" cy="${c.y.toFixed(1)}" r="${c.R.toFixed(1)}" fill="#18243a" fill-opacity="0.8" stroke="#3a4f6b" stroke-dasharray="3 6"/>`;
  });
  out = out.replace('<!--sites-->', siteAreas());
  out += hvAreas(g);
  const zones = stateZones(vis); out += zones[0];
  const rt = S.routed && routing();
  if (rt) out += routedLinks(E, rt, lit);
  else E.forEach((e) => {
    let a = S.nodes[e.a], b = S.nodes[e.b];
    if (a.g !== b.g && !(lit && lit(e)) && !loud(e)) { if (a.col) a = Object.assign({}, rim(S.groups[a.g], b), { g: a.g }); else if (b.col) b = Object.assign({}, rim(S.groups[b.g], a), { g: b.g }); }
    let cx = (a.x + b.x) / 2, cy = (a.y + b.y) / 2;
    if (a.g !== b.g && S.groups[a.g] && S.groups[b.g]) { const A = S.groups[a.g], B = S.groups[b.g]; cx = cx * 0.35 + (A.x + B.x) / 2 * 0.65; cy = cy * 0.35 + (A.y + B.y) / 2 * 0.65; }
    const lc = lit && lit(e);
    out += link(a, b, { x: cx, y: cy }, lc || edgeCats(e), e.attack, e.lvl, (e.unusual || []).length > 0, !!lc, lit, e.age_min);
  });
  const list = [...vis].map((ip) => S.nodes[ip]).filter(Boolean).sort((a, b) => rad(a) - rad(b));
  // a few shared colour gradients instead of one per circle
  const grads = {}; let gi = 0;
  const gradOf = (c) => { const k = c.c0 + c.c1 + c.c2 + c.mid; if (!grads[k]) { grads[k] = 'ng' + (gi++); out += `<radialGradient id="${grads[k]}" cx="50%" cy="50%" r="50%"><stop offset="0%" stop-color="${c.c0}"/><stop offset="${c.mid}" stop-color="${c.c1}"/><stop offset="100%" stop-color="${c.c2}"/></radialGradient>`; } return grads[k]; };
  // zoomed far out the names would be too small to read: draw only those that matter
  const scale = ($('svg').clientWidth || 1000) / curVB().w, small = 12 * scale < 6.5;
  // hosts that stand close together show their names when you zoom in, or when somebody gave them one
  const close = !!S.view && 12 * scale >= 15, ownPer = {}; list.forEach((n) => { if (n.dense && n.own) ownPer[n.g] = (ownPer[n.g] || 0) + 1; });
  // dozens of "new" hosts at once in one network is a discovery or a new feed, not news: no blinking
  const newPer = {}; list.forEach((n) => { if (n.new) newPer[n.g] = (newPer[n.g] || 0) + 1; });
  const roomy = new Set();
  if (close) {
    const v0 = curVB(), h = 15 / scale, boxes = [];
    list.filter((n) => n.dense && n.x > v0.x - 60 && n.x < v0.x + v0.w + 60 && n.y > v0.y - 60 && n.y < v0.y + v0.h + 60).sort((a, b) => rad(b) - rad(a)).forEach((n) => {
      const w = short(n).length * 4.1 / scale, b = [n.x - w, n.y + rad(n) + 2 / scale, n.x + w, n.y + rad(n) + 2 / scale + h];
      if (boxes.every((o) => b[2] < o[0] || b[0] > o[2] || b[3] < o[1] || b[1] > o[3])) { boxes.push(b); roomy.add(n.ip); }
    });
  }
  list.forEach((n) => {
    const r = rad(n), c = colors(n), dim = !picked(n) || (focus && focus !== n.ip && !neigh.has(n.ip));
    const plain = n.agg || n.many;       // no host page to open
    out += plain ? `<g data-ip="${esc(n.ip)}" data-agg="1"${n.many ? ' data-many="1"' : ''}>` :
      `<a href="/host/${esc(n.ip)}" target="_blank" rel="noopener" aria-label="${esc(n.name + ', ' + n.ip + ': ' + NOX.t('graph.open_details'))}" data-ip="${esc(n.ip)}">`;
    const gid = n.agg ? '' : gradOf(c);
    const op = dim ? 0.3 : (focus || !found || found.has(n.ip) ? 1 : (near.has(n.ip) ? 0.5 : 0.2));
    out += `<g opacity="${op}" style="cursor:pointer">`;
    if (S.sel === n.ip) out += `<circle cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="${(r + 5).toFixed(1)}" fill="none" stroke="#e6efff" stroke-opacity="0.5" stroke-width="3"/>`;
    if (n.new && newPer[n.g] <= 30) out += `<circle class="blink" cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="${(r + 7).toFixed(1)}" fill="none" stroke="#ffd84a" stroke-width="3"/>`;
    if (n.unusual) out += `<circle cx="${(n.x + r * 0.78).toFixed(1)}" cy="${(n.y - r * 0.78).toFixed(1)}" r="4.5" fill="${NEWB}" stroke="#0b111a" stroke-width="1.5"/>`;
    if (n.finds) {      // a sheet of log lines, bottom right
      const x = n.x + r * 0.72, y = n.y + r * 0.72;
      out += `<g transform="translate(${(x - 5).toFixed(1)} ${(y - 6).toFixed(1)})"><rect width="11" height="13" rx="2" fill="#fff" stroke="#0b111a" stroke-width="1.5"/><path d="M2.5 4h6M2.5 6.5h6M2.5 9h4" stroke="#223252" stroke-width="1.3"/></g>`;
    }
    if (n.svc) out += `<circle cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="${(r + 4).toFixed(1)}" fill="none" stroke="${n.quiet ? '#8b9ab0' : SVC}" stroke-width="2"/>`;   // named in Settings
    if (ROLE_RING[n.role]) out += `<circle cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="${(r + 4).toFixed(1)}" fill="none" stroke="${ROLE_RING[n.role][0]}" stroke-width="2" stroke-dasharray="${ROLE_RING[n.role][1]}"/>`;
    out += n.agg ? `<circle cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="${r.toFixed(1)}" fill="#1c2c47" stroke="#5a7ab0" stroke-width="1.5" stroke-dasharray="3 3"/>` :
      (n.hv != null ? `<rect x="${(n.x - Math.min(r, 9)).toFixed(1)}" y="${(n.y - Math.min(r, 9)).toFixed(1)}" width="${(2 * Math.min(r, 9)).toFixed(1)}" height="${(2 * Math.min(r, 9)).toFixed(1)}" rx="2.5" fill="url(#${gid})" stroke="${c.ring}" stroke-width="${c.w}"/>` :
        `<circle cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="${r.toFixed(1)}" fill="url(#${gid})" stroke="${c.ring}" stroke-width="${c.w}"/>`);
    if (n.many) out += `<circle cx="${n.x.toFixed(1)}" cy="${n.y.toFixed(1)}" r="${(r + 3).toFixed(1)}" fill="none" stroke="${c.ring}" stroke-opacity="0.6" stroke-width="1.2"/>`;
    out += levelMark(n, r);
    if (n.probs && n.prob.severity > 1) {      // a problem in Zabbix, from Warning up: a triangle over the circle, bottom left, never smaller than 13 px on the screen
      const k = Math.max(1, 6.5 / 7.5 / scale), x = n.x - r * 0.72, y = n.y + r * 0.62;
      out += `<g class="prob" transform="translate(${x.toFixed(1)} ${y.toFixed(1)}) scale(${k.toFixed(2)})"><path d="M0 -7.5L7.5 5.5H-7.5Z" fill="${PROB}" stroke="#0b111a" stroke-width="1.5" stroke-linejoin="round"/><path d="M0 -3v4M0 3v1" stroke="#1d1230" stroke-width="1.6"/></g>`;
    }
    const named = (n.dense ? roomy.has(n.ip) || (!close && n.own && ownPer[n.g] <= 12) : !small) || n.agg || n.svc || n.ip === focus || neigh.has(n.ip) || n.ip === S.sel || (found && found.has(n.ip)) || ((n.att_out || n.att_in) && !(n.dense && inPanels())) || (!n.dense && r * scale > 9);
    if (!named || (S.areaOf[n.ip] && S.groups[n.g] && S.groups[n.g].hw)) { out += `</g>${plain ? '</g>' : '</a>'}`; return; }
    const side = n.col != null;      // in the cloud of Panels the name stands beside the circle
    out += `<text x="${(side ? n.x + r + ringOf(n) + 4 : n.x).toFixed(1)}" y="${(side ? n.y + 4 : n.y + r + (n.att_out && n.lvl_out > 2 ? 28 : n.dense && close ? 14 / scale : 15)).toFixed(1)}" text-anchor="${side ? 'start' : 'middle'}" font-size="${n.dense && close ? (13 / scale).toFixed(2) : 12}" font-weight="500" fill="${n.agg ? '#a3c2f0' : '#d8e1ec'}" stroke="#0b111a" stroke-width="${n.dense && close ? (3 / scale).toFixed(2) : 3.5}" paint-order="stroke">${esc(n.agg && n.ip === '0.0.0.0' ? NOX.t('graph.inet_other') : (n.ip === focus || n.ip === S.sel ? label(n) : short(n)) + (n.signers > 1 && !n.m365 ? ' · ' + NOX.t('graph.users_n', { n: NOX.num(n.signers) }) : ''))}</text></g>${plain ? '</g>' : '</a>'}`;
  });
  out += zones[1];
  Object.values(S.groups).forEach((c) => {
    if (!inPick(c.id)) return;
    if (c.hw && titleLines(c) > 1) {      // a narrow box: address and name one above the other
      const name = shortName(c), fit = Math.max(12, Math.floor(2 * c.hw / 7.9)), y = c.y - c.hh;
      out += `<text x="${c.x.toFixed(1)}" text-anchor="middle" font-size="13" font-weight="600" fill="#8296b0" stroke="#0b111a" stroke-width="5" paint-order="stroke" font-family="JetBrains Mono, monospace"><title>${esc(c.label)}</title><tspan x="${c.x.toFixed(1)}" y="${(y - 22).toFixed(1)}">${esc(c.id)}</tspan><tspan x="${c.x.toFixed(1)}" y="${(y - 7).toFixed(1)}">${esc(name.length > fit ? name.slice(0, fit - 1) + '…' : name)}</tspan></text>`;
      return;
    }
    out += `<text x="${c.x.toFixed(1)}" y="${(c.y - (c.internet ? (c.hw ? c.hh + bumps(c).top : c.Rm * 1.35) : halfH(c)) - 8).toFixed(1)}" text-anchor="middle" font-size="13" font-weight="600" fill="${c.internet ? '#a3c2f0' : '#8296b0'}" stroke="#0b111a" stroke-width="5" paint-order="stroke" font-family="JetBrains Mono, monospace">${esc(c.internet ? NOX.t('graph.internet') : (S.outlined.has(c.site) ? c.id + ' · ' + shortName(c) : c.label))}</text>`;
  });
  const svg = $('svg');
  const v = curVB();
  svg.setAttribute('viewBox', `${v.x.toFixed(1)} ${v.y.toFixed(1)} ${v.w.toFixed(1)} ${v.h.toFixed(1)}`);
  if (S.drag && S.drag.sel) {
    const r = S.drag.sel;
    out += `<rect x="${Math.min(r.x0, r.x1)}" y="${Math.min(r.y0, r.y1)}" width="${Math.abs(r.x1 - r.x0)}" height="${Math.abs(r.y1 - r.y0)}" fill="#5aa9ff" fill-opacity="0.08" stroke="#5aa9ff" stroke-dasharray="6 4" vector-effect="non-scaling-stroke"/>`;
  }
  svg.innerHTML = out;
  $('resetZoom').hidden = !S.view;
  const empty = $('empty');
  empty.hidden = list.length > 0;
  if (!list.length) empty.textContent = NOX.t(S.onlyAtt ? 'graph.no_attacks' : (S.onlyNew ? 'graph.no_unusual' : 'graph.no_data'));
  renderTip(); renderSide();
}

// the Internet group is drawn as a cloud around its circle (the layout still uses the circle)
function cloudPath(c) {
  if (c.hw) {
    const b = bumps(c), f = (v) => v.toFixed(1), h = 2 * c.hh / b.m; let x = c.x - c.hw, y = c.y + c.hh, d = `M${f(x)} ${f(y)}`;
    const arc = (len) => `A${f(len * ARC)} ${f(len * ARC)} 0 0 1 ${f(x)} ${f(y)}`;
    for (let i = 0; i < b.m; i++) { y -= h; d += arc(h); }
    b.wide.forEach((w) => { x += w; d += arc(w); });
    for (let i = 0; i < b.m; i++) { y += h; d += arc(h); }
    return d + 'Z';
  }
  const k = c.Rm * 1.05, P = (x, y) => `${(c.x + x * k).toFixed(1)},${(c.y + y * k).toFixed(1)}`, A = (r) => `${(r * k).toFixed(1)},${(r * k).toFixed(1)} 0 0 0`;
  return `M${P(-1.2, 1)} L${P(1.2, 1)} A${A(0.6)} ${P(1.35, 0)} A${A(0.9)} ${P(0.4, -1.05)} A${A(0.85)} ${P(-0.9, -0.7)} A${A(0.9)} ${P(-1.2, 1)} Z`;
}

// In the cloud a line to the second column and beyond would run across the names before it. It ends at the edge of the
// cloud until you point at one of its ends; attacks and unusual traffic are always drawn to the end.
const loud = (e) => e.attack > 0 || (e.unusual || []).length > 0;
// one link: a band of colours (one per kind of traffic), red dashes for attacks, amber dots for new behaviour
function link(a, b, c, byCat, attack, lvl, unusual, touch, focus, age) {
  let out = '';
  const cs = Object.keys(byCat).map(Number).sort();
  const dx = b.x - a.x, dy = b.y - a.y, dd = Math.hypot(dx, dy) || 1, nx = -dy / dd, ny = dx / dd;
  const cx = c ? c.x : (a.x + b.x) / 2, cy = c ? c.y : (a.y + b.y) / 2;
  const ws = cs.map((k) => (k === NOX.SIGNINS ? 1.2 + 7 * Math.sqrt(Math.min(1, byCat[k])) : Math.min(12, 1 + Math.log2(1 + byCat[k] / 2e6) * 1.1)));
  const total = ws.reduce((x, y) => x + y, 0) + (cs.length - 1) * 2; let off = -total / 2;
  const P = (o) => `M${(a.x + nx * o).toFixed(1)} ${(a.y + ny * o).toFixed(1)} Q${(cx + nx * o).toFixed(1)} ${(cy + ny * o).toFixed(1)} ${(b.x + nx * o).toFixed(1)} ${(b.y + ny * o).toFixed(1)}`;
  cs.forEach((k, i) => {
    const o = off + ws[i] / 2; off += ws[i] + 2;
    const op = focus ? (touch ? 0.95 : 0.05) : (age > 10 ? 0.12 : 0.22);
    out += `<path d="${P(o)}" fill="none" stroke="${NOX.CATS[k].color}" stroke-width="${(touch ? ws[i] + 1 : ws[i]).toFixed(1)}" stroke-opacity="${op}" stroke-linecap="round"/>`;
  });
  if (unusual) out += `<path d="${P(0)}" fill="none" stroke="${NEWB}" stroke-width="${touch ? 3 : 2.2}" stroke-opacity="${focus ? (touch ? 1 : 0.1) : 0.75}" stroke-dasharray="1.5 5" stroke-linecap="round"/>`;
  if (attack > 0) out += `<path d="${P(0)}" fill="none" stroke="${LEVEL[lvl || 2]}" stroke-width="${touch ? 3 : 2}" stroke-opacity="${focus ? (touch ? 1 : 0.08) : 0.45}" stroke-dasharray="7 6"/>`;
  return out;
}

// "Through routers": host -> gateway of its network -> router -> gateway -> host. Traffic inside one network stays direct.
function gwPoint(gid, rid) {
  const g = S.groups[gid], h = S.hubs[rid];
  if (!g) return null;
  return h ? rim(g, h) : { x: g.x, y: g.y - halfH(g) };
}
function routedLinks(E, rt, lit) {
  const esc = NOX.esc, via = {}, siteR = {}; rt.routers.forEach((r) => { siteR[r.id] = r.site; });
  rt.paths.forEach((p) => {      // every router in via reported the traffic: first the one of a's site, last the one of b's
    const own = (gid) => { const g = S.groups[gid]; return g && g.site ? p.via.find((r) => siteR[r] === g.site) : null; };
    const w = [...new Set([own(p.a), p.via[0], own(p.b)].filter(Boolean))], ra = own(p.a), rb = own(p.b);
    const way = w.filter((r) => r !== ra && r !== rb); if (ra) way.unshift(ra); if (rb && rb !== ra) way.push(rb);
    via[p.a + '|' + p.b] = way; via[p.b + '|' + p.a] = way.slice().reverse();
  });
  const segs = {}, gwUsed = {}, unknown = {};
  const facing = rim;
  // the middle of a line of unknown path, moved out of any other network it would cross
  const around = (p, q, ends) => {
    const m = { x: (p.x + q.x) / 2, y: (p.y + q.y) / 2 }, dx = q.x - p.x, dy = q.y - p.y, d = Math.hypot(dx, dy) || 1;
    const others = Object.values(S.groups).filter((g) => !ends.includes(g.id)), free = (o) => others.every((g) => !holds(g, o.x, o.y, 16));
    for (let k = 0; k <= 40; k++) for (const w of [1, -1]) { const o = { x: m.x - dy / d * k * 20 * w, y: m.y + dx / d * k * 20 * w }; if (free(o)) return o; }
    return m;
  };
  const seg = (key, p1, p2, e, lc, r, gw, r2) => {
    const s = segs[key] || (segs[key] = { p1, p2, r, r2, gw, far: key[0] === 's' && p1.col > 0, cats: {}, attack: 0, lvl: 0, unusual: false, age: 1e9, lit: null });
    Object.entries(edgeCats(e)).forEach(([k, v]) => { s.cats[k] = (s.cats[k] || 0) + v; });
    s.attack += e.attack; s.lvl = Math.max(s.lvl, e.lvl || 0); s.unusual = s.unusual || (e.unusual || []).length > 0; s.age = Math.min(s.age, e.age_min);
    if (lc) {      // the part of this line's traffic that stands out
      const l = s.lit || (s.lit = { cats: {}, attack: 0, lvl: 0, unusual: false });
      Object.entries(lc).forEach(([k, v]) => { l.cats[k] = (l.cats[k] || 0) + v; });
      l.attack += e.attack; l.lvl = Math.max(l.lvl, e.lvl || 0); l.unusual = l.unusual || (e.unusual || []).length > 0;
    }
  };
  let out = '';
  E.forEach((e) => {
    const a = S.nodes[e.a], b = S.nodes[e.b], lc = lit && lit(e);
    if (a.g === b.g) {
      out += link(a, b, null, lc || edgeCats(e), e.attack, e.lvl, (e.unusual || []).length > 0, !!lc, lit, e.age_min);
      return;
    }
    const r = via[a.g + '|' + b.g];
    if (!r || !r.length) {            // no router reports this traffic: say so instead of guessing one
      const A = S.groups[a.g], B = S.groups[b.g]; if (!A || !B) return;
      const p = facing(A, B), q = facing(B, A), k = [a.g, b.g].sort().join('|'), ka = a.g + '|?' + b.g, kb = b.g + '|?' + a.g;
      gwUsed[ka] = p; gwUsed[kb] = q; unknown['u|' + k] = unknown['u|' + k] || around(p, q, [a.g, b.g]);
      seg('s|' + e.a + '|?' + b.g, a, p, e, lc, '', ka); seg('s|' + e.b + '|?' + a.g, b, q, e, lc, '', kb);
      seg('u|' + k, p, q, e, lc, '', ka);
      return;
    }
    const r1 = r[0], r2 = r[r.length - 1], ga = gwPoint(a.g, r1), gb = gwPoint(b.g, r2), ka = a.g + '|' + r1, kb = b.g + '|' + r2;
    if (!ga || !gb || r.some((x) => !S.hubs[x])) return;
    gwUsed[ka] = ga; gwUsed[kb] = gb;
    seg('s|' + e.a + '|' + r1, a, ga, e, lc, r1, ka); seg('s|' + e.b + '|' + r2, b, gb, e, lc, r2, kb);
    seg('t|' + ka, ga, S.hubs[r1], e, lc, r1, ka); seg('t|' + kb, gb, S.hubs[r2], e, lc, r2, kb);
    for (let i = 1; i < r.length; i++) { const [x, y] = [r[i - 1], r[i]].sort(); seg('r|' + x + '|' + y, S.hubs[x], S.hubs[y], e, lc, x, '', y); }
  });
  // like the traffic lines, routers and gateways stay faint until you point at something that uses them
  const hr = S.hoverRouter, any = !!(lit || hr), on = new Set(), gwOn = new Set();
  Object.entries(segs).forEach(([key, s]) => {
    const u = unknown[key], bend = u && { x: 2 * u.x - (s.p1.x + s.p2.x) / 2, y: 2 * u.y - (s.p1.y + s.p2.y) / 2 };   // the curve passes through u
    const l = hr ? (s.r === hr || s.r2 === hr ? s : null) : s.lit;
    if (l) { on.add(s.r); if (s.r2) on.add(s.r2); gwOn.add(s.gw); }
    if (s.far && !l && !s.attack && !s.unusual) return;
    out += link(s.p1, s.p2, bend || null, (l || s).cats, (l || s).attack, (l || s).lvl, (l || s).unusual, !!l, any, s.age);
  });
  const dim = (lit) => (lit ? 1 : (any ? 0.15 : 0.4));
  Object.entries(unknown).forEach(([k, p]) => {
    out += `<g opacity="${dim(!hr && !!segs[k].lit)}"><title>${esc(NOX.t('graph.path_unknown'))}</title><circle cx="${p.x.toFixed(1)}" cy="${p.y.toFixed(1)}" r="9" fill="#0f1724" stroke="#8b9ab0" stroke-width="1.5" stroke-dasharray="3 2"/>` +
      `<text x="${p.x.toFixed(1)}" y="${(p.y + 4.5).toFixed(1)}" text-anchor="middle" font-size="12" font-weight="600" fill="#b6c2d2">?</text></g>`;
  });
  // gateways (diamonds on the rim) and routers (hexagons). In Panels things stand close together: the name of a gateway is
  // written only where it covers nothing else, or while its traffic stands out; the tooltip always has it.
  const taken = [], hit = (b) => taken.some((o) => b[0] < o[2] && b[2] > o[0] && b[1] < o[3] && b[3] > o[1]);
  if (inPanels()) {
    Object.values(S.groups).forEach((g) => { if (g.hw) taken.push([g.x - titleHalf(g), g.y - g.hh - 36, g.x + titleHalf(g), g.y - g.hh - 2]); });
    Object.values(S.nodes).forEach((n) => { if (n.x == null) return; const w = n.dense ? rad(n) : Math.max(rad(n), short(n).length * 3.3); taken.push([n.x - w, n.y - rad(n), n.x + w, n.y + rad(n) + (n.dense ? 0 : 18)]); });
    rt.routers.forEach((r) => { const h = S.hubs[r.id]; if (h) taken.push([h.x - 40, h.y - 24, h.x + 40, h.y + 42]); });
    Object.values(gwUsed).forEach((p) => taken.push([p.x - 8, p.y - 8, p.x + 8, p.y + 8]));
  }
  Object.entries(gwUsed).forEach(([k, p]) => {
    const gid = k.split('|')[0], gw = (rt.gateways || {})[gid] || {}, d = 8;
    const name = gw.ip ? gw.name : (gid === 'net' ? 'NAT' : NOX.t('graph.gateway')), b = [p.x - name.length * 3.2, p.y - d - 14, p.x + name.length * 3.2, p.y - d - 3];
    const say = !inPanels() || gwOn.has(k) || !hit(b); if (say) taken.push(b);
    out += `<g opacity="${dim(gwOn.has(k))}"><title>${esc(NOX.t('graph.gateway') + ': ' + (gw.ip || name))}</title><path d="M${p.x} ${p.y - d} L${p.x + d} ${p.y} L${p.x} ${p.y + d} L${p.x - d} ${p.y} Z" fill="#0f1724" stroke="#a3c2f0" stroke-width="2"/>` +
      (say ? `<text x="${p.x.toFixed(1)}" y="${(p.y - d - 5).toFixed(1)}" text-anchor="middle" font-size="10.5" fill="#a3c2f0" stroke="#0b111a" stroke-width="3" paint-order="stroke" font-family="JetBrains Mono, monospace">${esc(name)}</text>` : '') + '</g>';
  });
  rt.routers.forEach((r) => { const h = S.hubs[r.id]; if (h) out += `<g opacity="${dim(on.has(r.id) || hr === r.id)}">${routerIcon(r, h)}</g>`; });
  return out;
}

// the usual router symbol of network diagrams: a short cylinder with four arrows on top.
// The model is written under it only once someone has set it (right-click the router).
function routerIcon(r, h) {
  const esc = NOX.esc, x = h.x, y = h.y, w = 30, e = 10, f = (v) => v.toFixed(1);
  const title = NOX.t('graph.router') + ': ' + (r.model ? r.model + ' · ' : '') + r.name + (r.name !== r.id ? ' (' + r.id + ')' : '');
  const arrow = (x1, y1, x2, y2) => {
    const a = Math.atan2(y2 - y1, x2 - x1), hd = (px, py, an) => `<polygon points="${f(px)},${f(py)} ${f(px - 7 * Math.cos(an - 0.5))},${f(py - 7 * Math.sin(an - 0.5))} ${f(px - 7 * Math.cos(an + 0.5))},${f(py - 7 * Math.sin(an + 0.5))}" fill="#e6ddff"/>`;
    return `<line x1="${f(x1)}" y1="${f(y1)}" x2="${f(x2)}" y2="${f(y2)}" stroke="#e6ddff" stroke-width="2"/>` + hd(x2, y2, a) + hd(x1, y1, a + Math.PI);
  };
  return `<g data-router="${esc(r.id)}" style="cursor:context-menu"><title>${esc(title)}</title>` +
    `<rect x="${f(x - w)}" y="${f(y - 6)}" width="${2 * w}" height="16" fill="#2a1f55"/>` +
    `<ellipse cx="${f(x)}" cy="${f(y + 10)}" rx="${w}" ry="${e}" fill="#2a1f55" stroke="#9d86ff" stroke-width="2"/>` +
    `<rect x="${f(x - w + 1)}" y="${f(y - 6)}" width="${2 * w - 2}" height="16" fill="#2a1f55"/>` +
    `<line x1="${f(x - w)}" y1="${f(y - 6)}" x2="${f(x - w)}" y2="${f(y + 10)}" stroke="#9d86ff" stroke-width="2"/><line x1="${f(x + w)}" y1="${f(y - 6)}" x2="${f(x + w)}" y2="${f(y + 10)}" stroke="#9d86ff" stroke-width="2"/>` +
    `<ellipse cx="${f(x)}" cy="${f(y - 6)}" rx="${w}" ry="${e}" fill="#3a2c78" stroke="#9d86ff" stroke-width="2"/>` +
    arrow(x - 15, y - 10, x + 15, y - 2) + arrow(x - 15, y - 2, x + 15, y - 10) +
    `<text x="${f(x)}" y="${f(y + 36)}" text-anchor="middle" font-size="12" font-weight="600" fill="#cfc2ff" stroke="#0b111a" stroke-width="3.5" paint-order="stroke">${esc(r.model || r.name)}</text></g>`;
}

async function openRouterMenu(rid, x, y) {
  const rt = routing(); const r = rt && rt.routers.find((v) => v.id === rid); if (!r) return;
  const esc = NOX.esc, t = NOX.t, m = $('menu'), sites = [...new Set(S.data.groups.map((g) => g.site).concat(r.site).filter(Boolean))].sort();
  S.menu = rid; $('tip').hidden = true;
  m.innerHTML = `<div class="mh">${esc(t('graph.router'))}: ${esc(r.name)}<small>${esc(rid)}${r.suggest_hv ? ' · ' + esc(t('menu.suggest_hv')) : ''}</small></div>` +
    `<div class="mi" data-act="plain">${esc(t('menu.is_host'))}<small>${esc(t('menu.is_host_hint'))}</small></div>` +
    `<div class="mi" data-act="hv">${esc(t('menu.is_hv'))}<small>${esc(t('menu.is_hv_hint'))}</small></div>` +
    `<div class="msep">${esc(t('menu.router_model'))}</div>` +
    `<div class="mrename"><input type="text" id="menuModel" maxlength="40" value="${esc(r.model || '')}" placeholder="MikroTik RB5009"><button class="btn small primary" data-act="saveModel">${esc(t('set.save'))}</button></div>` +
    `<div class="mi" style="cursor:default"><small>${esc(t('menu.router_model_hint'))}</small></div>` +
    `<div class="msep">${esc(t('menu.router_site'))}</div><div class="mrename"><select id="menuSite"><option value="*"${r.site_set ? '' : ' selected'}>${esc(r.site_set ? t('menu.site_auto', { s: '…' }) : t('menu.site_auto', { s: r.site || t('menu.site_none') }))}</option>` +
      `<option value=""${r.site_set && !r.site ? ' selected' : ''}>${esc(t('menu.site_none'))}</option>` + sites.map((v) => `<option value="=${esc(v)}"${r.site_set && r.site === v ? ' selected' : ''}>${esc(v)}</option>`).join('') + '</select></div>' +
    ((r.addresses || []).length > 1 ? `<div class="msep">${esc(t('menu.router_addresses'))}</div>` + r.addresses.map((a) => `<div class="mi" data-act="split" data-addr="${esc(a)}">${esc(a)}${a === rid ? '' : ' · ' + esc(t('menu.router_split'))}</div>`).join('') : '') +
    (rt.routers.length > 1 ? `<div class="msep">${esc(t('menu.router_same'))}</div>` +
      rt.routers.filter((o) => o.id !== rid).map((o) => `<div class="mi" data-act="same" data-to="${esc(o.id)}">${esc(o.model || o.name)}<small>${esc(o.id)}</small></div>`).join('') : '');
  m.hidden = false;
  const rc = $('canvas').getBoundingClientRect();
  m.style.left = Math.min(x - rc.left, rc.width - 280) + 'px';
  m.style.top = Math.min(y - rc.top, rc.height - m.offsetHeight - 8) + 'px';
  const save = async () => {
    try { await NOX.post('/api/routers/' + encodeURIComponent(rid), { model: $('menuModel').value }); } catch (e) { alertLine(e.message); }
    closeMenu(); load();
  };
  m.onclick = async (ev) => {
    if (ev.target.closest('[data-act=saveModel]')) return save();
    const k = ev.target.closest('[data-act=hv],[data-act=plain]');
    if (k) {
      try { await NOX.post('/api/routers/' + encodeURIComponent(rid), { kind: k.dataset.act === 'hv' ? 'hypervisor' : 'host' }); } catch (e) { alertLine(e.message); }
      S.gposR = {}; closeMenu(); load(); return;
    }
    const it = ev.target.closest('[data-act=same],[data-act=split]'); if (!it) return;
    const body = it.dataset.act === 'same' ? [rid, { same_as: it.dataset.to }] : [it.dataset.addr, { same_as: '' }];
    if (it.dataset.act === 'split' && it.dataset.addr === rid) return;
    try { await NOX.post('/api/routers/' + encodeURIComponent(body[0]), body[1]); } catch (e) { alertLine(e.message); }
    S.gposR = {}; closeMenu(); load();
  };
  $('menuSite').onchange = async (ev) => {
    const v = ev.target.value;
    try { await NOX.post('/api/routers/' + encodeURIComponent(rid), { site: v === '*' ? null : v.slice(1) }); } catch (e) { alertLine(e.message); }
    closeMenu(); load();
  };
  $('menuModel').addEventListener('keydown', (ev) => { if (ev.key === 'Enter') save(); });
  $('menuModel').focus();
}

// Somebody administers a machine for the first time (SSH, RDP, WinBox ...): of all unusual things the one to look at first.
const adminText = (x) => `${x.src_name} → ${x.dst_name} · ${NOX.port(x.port, ['TCP'])}`;
// right click on "Unusual": everything unusual in all networks is normal. It cannot be undone, so it asks once more.
function openUnusualMenu() {
  const esc = NOX.esc, t = NOX.t, m = $('menu'), n = (S.data.baseline || {}).new || 0, finds = S.data.nodes.filter((x) => x.finds && !x.agg).map((x) => x.ip), until = S.data.now, admin = S.data.admin || [];
  const nets = new Set(S.data.nodes.filter((x) => x.unusual || x.finds).map((x) => x.g)).size, count = t('menu.everything_count', { n, f: finds.length, g: nets });
  S.menu = 'unusual'; $('tip').hidden = true;
  m.innerHTML = `<div class="mh">${esc(t('graph.unusual'))}<small>${esc(count)}</small></div>` +
    (admin.length ? `<div class="mt">${esc(t('graph.admin'))}</div>` + admin.slice(0, 8).map((x) => `<a class="mi" href="/host/${encodeURIComponent(x.dst)}#learn">${esc(adminText(x))}<small>${esc(NOX.ago(S.data.now - x.last))}</small></a>`).join('') + (admin.length > 8 ? `<div class="mi"><small>+${admin.length - 8}</small></div>` : '') : '') +
    (n || finds.length ? `<div class="mi" data-act="everything">${esc(t('menu.everything_normal'))}<small>${esc(t('menu.everything_hint'))}</small></div>` : `<div class="mi">${esc(t('graph.no_unusual'))}</div>`);
  m.hidden = false;
  const rc = $('canvas').getBoundingClientRect(), b = $('onlyNew').getBoundingClientRect();
  m.style.left = Math.max(8, Math.min(b.left - rc.left, rc.width - 280)) + 'px'; m.style.top = '8px';
  let sure = false;
  m.onclick = async (ev) => {
    const it = ev.target.closest('[data-act]'); if (!it) return;
    ev.stopPropagation();      // the text under the mouse is replaced: that is not a click beside the menu
    if (!sure) { sure = true; it.innerHTML = `<b>${esc(t('menu.everything_sure'))}</b><small>${esc(t('menu.everything_hint'))}</small>`; return; }
    m.onclick = null; it.textContent = '…';
    try { await NOX.post('/api/normal', { until, hosts: finds }); S.tidyDue = true; } catch (e) { alertLine(e.message); }
    closeMenu(); load();
  };
}
function openGroupMenu(gid, x, y) {
  const esc = NOX.esc, t = NOX.t, m = $('menu'), isPrim = S.data.primary === gid;
  // exactly the hosts that are marked now: what turns up while the menu is open is not waved through
  const odd = S.data.nodes.filter((n) => n.g === gid && !n.agg && (n.unusual || n.finds)), who = odd.slice(0, 6).map(short).join(', ') + (odd.length > 6 ? ' +' + (odd.length - 6) : '');
  S.menu = 'group:' + gid; $('tip').hidden = true;
  m.innerHTML = `<div class="mh">${esc(groupLabel(gid))}<small>${esc(gid)}</small></div>` +
    (odd.length ? `<div class="mi" data-act="allNormal">${esc(t('menu.all_normal', { n: odd.length }))}<small>${esc(who)}</small><small>${esc(t('menu.all_normal_hint'))}</small></div>` : '') +
    (gid === 'net' ? '' : `<div class="mi${isPrim ? ' on' : ''}" data-act="primary">${isPrim ? '✓ ' : ''}${esc(t('menu.primary'))}<small>${esc(t('menu.primary_hint'))}</small></div>`) +
    `<div class="mi" data-act="auto">${esc(t('menu.primary_auto'))}</div>` +
    `<div class="mi" data-act="zoom">${esc(t('menu.zoom_group'))}</div>`;
  m.hidden = false;
  const rc = $('canvas').getBoundingClientRect();
  m.style.left = Math.min(x - rc.left, rc.width - 280) + 'px';
  m.style.top = Math.min(y - rc.top, rc.height - m.offsetHeight - 8) + 'px';
  m.onclick = async (ev) => {
    const it = ev.target.closest('[data-act]'); if (!it) return;
    if (it.dataset.act === 'zoom') { closeMenu(); pickGroup(gid); return; }
    if (it.dataset.act === 'allNormal') {
      m.onclick = null; it.textContent = '…';
      try { for (const n of odd) await NOX.post('/api/hosts/' + encodeURIComponent(n.ip), { normal: true, dismiss_findings: true }); S.tidyDue = true; } catch (e) { alertLine(e.message); }
      closeMenu(); load(); return;
    }
    try { await NOX.post('/api/settings/primary', { group: it.dataset.act === 'primary' ? gid : '' }); } catch (e) { alertLine(e.message); }
    closeMenu(); load();
  };
}

// a hypervisor is an area inside its network: its VMs sit inside, the physical host itself is a small square
// on the area's top edge (drawn there, so its lines start there too)
function shortName(c) {      // inside an outline that says "Site", the network needs only the rest of its name
  const name = c.label.includes(' · ') ? c.label.split(' · ').slice(1).join(' · ') : c.label;
  return name.startsWith(c.site + ' - ') ? name.slice(c.site.length + 3) : name;
}
// a quiet outline around the networks of one site, with its routers in Through routers; never around somebody else's network
function siteAreas() {
  const by = {}; S.outlined = new Set(); S.siteBox = {};
  Object.values(S.groups).forEach((c) => { if (c.site && !c.internet && inPick(c.id)) (by[c.site] = by[c.site] || []).push(c); });
  let out = '';
  const rt = S.routed && routing(), hubs = {}; if (rt) rt.routers.forEach((r) => { const h = S.hubs[r.id]; if (h) hubs[r.id] = { hub: true, x: h.x, y: h.y, site: r.site }; });
  const size = Math.min(34, Math.max(16, 13 / ((($('svg').clientWidth || 1000) / curVB().w) || 1)));      // readable when zoomed far out
  Object.entries(by).forEach(([site, gs]) => {
    const own = Object.values(hubs).filter((h) => h.site === site);
    if (gs.length + own.length < 2) return;
    const pts = outlinePts(gs.concat(own));
    const P = hull(pts);
    const inside = (x, y, r) => P.every(([ax, ay], i) => { const [bx, by2] = P[(i + 1) % P.length], d = Math.hypot(bx - ax, by2 - ay) || 1; return ((bx - ax) * (y - ay) - (by2 - ay) * (x - ax)) / d > -r; });
    if (Object.values(S.groups).some((c) => !gs.includes(c) && inside(c.x, c.y, 0))) return;      // really in it, not just touching
    if (Object.values(hubs).some((h) => h.site !== site && inside(h.x, h.y, 0))) return;
    S.outlined.add(site);
    const xs = P.map((p) => p[0]), ys = P.map((p) => p[1]), y0 = Math.min(...ys), top = P.filter((p) => p[1] < y0 + 1), tx = (Math.min(...top.map((p) => p[0])) + Math.max(...top.map((p) => p[0]))) / 2;
    S.siteBox[site] = { x: Math.min(...xs) - 20, y: y0 - 40, w: Math.max(...xs) - Math.min(...xs) + 40, h: Math.max(...ys) - y0 + 60 };
    out += (inPanels() ? `<rect x="${Math.min(...xs).toFixed(1)}" y="${y0.toFixed(1)}" width="${(Math.max(...xs) - Math.min(...xs)).toFixed(1)}" height="${(Math.max(...ys) - y0).toFixed(1)}" rx="24"` : `<path d="M${P.map((p) => p[0].toFixed(1) + ' ' + p[1].toFixed(1)).join('L')}Z"`) + ` fill="#8fa6d8" fill-opacity="0.035" stroke="#8fa6d8" stroke-opacity="0.65" stroke-width="1.6" stroke-dasharray="10 7" stroke-linejoin="round" pointer-events="none"/>` +
      `<text data-site="${NOX.esc(site)}" x="${tx.toFixed(1)}" y="${(y0 - 9).toFixed(1)}" text-anchor="middle" font-size="${size.toFixed(1)}" font-weight="700" fill="#c3d2f2" stroke="#0b111a" stroke-width="5" paint-order="stroke" style="cursor:pointer">${NOX.esc(site)}</text>`;
  });
  return out;
}
function hull(pts) {      // convex hull, clockwise on screen
  pts.sort((a, b) => a[0] - b[0] || a[1] - b[1]);
  const half = (list) => { const h = []; list.forEach((p) => { while (h.length > 1 && (h[h.length - 1][0] - h[h.length - 2][0]) * (p[1] - h[h.length - 2][1]) - (h[h.length - 1][1] - h[h.length - 2][1]) * (p[0] - h[h.length - 2][0]) <= 0) h.pop(); h.push(p); }); h.pop(); return h; };
  return half(pts).concat(half(pts.slice().reverse()));
}

function hvAreas(only) {
  const esc = NOX.esc, cl = {}, info = {};
  (S.data.hypervisors || []).forEach((h) => { info[h.name] = h; });
  S.data.nodes.forEach((n) => {
    const k = hvKey(n); if (!k || n.out || n.x == null || (S.groups[n.g] && S.groups[n.g].hw) || (only && !inPick(n.g))) return;
    (cl[n.g + '|' + k] = cl[n.g + '|' + k] || { name: k, g: n.g, ms: [] }).ms.push(n);
  });
  S.areaOf = {};
  let out = '';
  Object.values(cl).forEach((c) => {
    const G = S.groups[c.g] || {}, own = G.plan && G.plan.boxes && G.plan.boxes.list.find((b) => b.k === c.name);
    // where hosts stand close together a box has room of its own only if it holds at least two
    if (c.ms.length < 2 && (S.groups[c.g] || {}).plan) return;
    const pad = 14;
    const o = own && { x: G.x + G.plan.core.x + own.x, y: G.y + G.plan.core.y + own.y };
    const x0 = o ? o.x : Math.min(...c.ms.map((n) => n.x - rad(n))) - pad, x1 = o ? o.x + own.w : Math.max(...c.ms.map((n) => n.x + rad(n))) + pad;
    const y0 = o ? o.y : Math.min(...c.ms.map((n) => n.y - rad(n))) - pad - 6, y1 = o ? o.y + own.h : Math.max(...c.ms.map((n) => n.y + rad(n) + 16)) + pad;
    const h = info[c.name] || {};
    const host = S.data.nodes.find((n) => n.hv != null && n.name === c.name && n.g === c.g && !n.out);
    if (host) { host.x = x0 + 16; host.y = y0; S.areaOf[host.ip] = true; }
    const all = [c.name, h.platform, NOX.t('graph.vms_n', { n: h.vms || c.ms.length })].filter(Boolean), label = o && all.join(' · ').length * 5.6 > own.w - 20 ? c.name : all.join(' · ');
    out += `<rect x="${x0.toFixed(1)}" y="${y0.toFixed(1)}" width="${(x1 - x0).toFixed(1)}" height="${(y1 - y0).toFixed(1)}" rx="16" fill="#223252" fill-opacity="0.9" stroke="#8aa2c8" stroke-width="1.3"/>` +
      `<text x="${(x0 + (host ? 30 : 14)).toFixed(1)}" y="${(y0 + 4).toFixed(1)}" font-size="11" fill="#d8e1ec" stroke="#0b111a" stroke-width="3" paint-order="stroke">${esc(label)}</text>`;
  });
  return out;
}

let frame = 0;
function fresh() { S.gpos = {}; S.gposR = {}; S.rel = {}; S.core = {}; S.gR = {}; S.gLaid = {}; S.fit = {}; S.gB = {}; S.slots = {}; S.cols = {}; S.view = null; }      // lay everything out anew
function renderSoon() { if (!frame) frame = requestAnimationFrame(() => { frame = 0; render(); }); }

function renderTip() {
  const tip = $('tip'), n = S.hover && S.nodes[S.hover];
  if (!n || S.menu) { tip.hidden = true; return; }
  const esc = NOX.esc, ports = portsOf(n.ip).slice(0, 5).map((p) => NOX.port(p[0], protosOf(n.ip, p[0]))).join(', ');
  const ago = n.first_ago_min;
  const first = ago == null ? '—' : (n.new ? NOX.t('graph.new_ago', { n: ago }) : NOX.ago(ago * 60));
  const links = S.data.edges.filter((e) => e.a === n.ip || e.b === n.ip).length;
  const bytes = n.bytes;
  tip.innerHTML = `<div class="n">${esc(label(n))}</div><div class="ip">${esc(n.m365 ? NOX.t('graph.m365') : n.many ? NOX.t('graph.many_text', { n: n.many.length, b: NOX.bytes(n.bytes) }) : n.ip)}</div>` +
    (n.rdns ? `<div class="mono" style="font-size:11px;color:#a3c2f0;word-break:break-all">${esc(n.rdns)}</div>` : '') + `<div class="muted" style="margin-bottom:6px">${esc(groupLabel(n.g))}</div>` +
    `<div>${esc(NOX.t('graph.first_seen'))}: <b style="color:${n.new ? '#ffd84a' : '#f3f6fa'}">${esc(first)}</b>${n.via ? ' · ' + esc(NOX.t('graph.source')) + ': ' + esc(viaLabel(n.via)) : ''}</div>` +
    (n.svc ? `<div style="color:${SVC}">${esc(NOX.t(n.svc.length > 1 ? 'graph.svc_shared' : 'graph.svc'))}: ${esc(n.svc.join(', '))}</div>` : '') +
    (n.hv != null ? `<div>${esc(NOX.t('graph.hypervisor_n', { n: n.hv }))}${n.hv_platform ? ' · ' + esc(n.hv_platform) : ''}</div>` : '') +
    (n.vm ? `<div>${esc(NOX.t('graph.vm_platform', { p: n.vm }))}</div>` : '') +
    (n.runs_on ? `<div>${esc(NOX.t('graph.runs_on'))}: <b>${esc(n.runs_on)}</b></div>` : '') +
    (n.role ? `<div>${esc(NOX.t('role.label'))}: <b>${esc(NOX.t('role.' + n.role))}</b></div>` : '') +
    (n.signs ? `<div style="color:${NOX.CATS[NOX.SIGNINS].color}"><b>${esc(NOX.t('graph.signins', { n: NOX.num(n.signs), u: NOX.num(n.signers) }))}</b></div>` : '') +
    (n.quiet ? `<div>${esc(NOX.t('graph.signins_none', { a: NOX.ago(S.data.now - n.quiet) }))}</div>` : '') +
    (n.m365 ? '' : `<div>${esc(NOX.t('graph.connections'))}: <b>${NOX.num(n.conns - (n.signs || 0))}</b></div>` +
    `<div>${esc(NOX.t('graph.traffic'))}: <b>${NOX.bytes(bytes)}</b> · ${esc(NOX.t('graph.peers'))}: <b>${links}</b></div>`) +
    (ports ? `<div>${esc(NOX.t('graph.ports'))}: <span class="mono">${esc(ports)}</span></div>` : '') +
    (n.probs ? `<div style="color:${PROB}">${esc(NOX.t(n.probs === 1 ? 'zbx.one' : 'zbx.many', { n: n.probs }))}: ${esc(NOX.t('zbx.sev' + n.prob.severity))}<br><span style="color:#fff;overflow-wrap:anywhere">${esc(n.prob.text.slice(0, 140))}</span></div>` : '') +
    (n.finds ? `<div style="color:#fff">${esc(NOX.t(n.finds === 1 ? 'find.one' : 'find.many', { n: n.finds }))}: ${esc(NOX.t('find.' + n.find.type))}<br><span class="mono" style="font-size:11px;overflow-wrap:anywhere">${esc((n.find.sample || n.find.text).slice(0, 140))}</span></div>` : '') +
    (n.unusual ? `<div style="color:${NEWB}">${esc(NOX.t('graph.unusual_ports'))}: <span class="mono">${esc(unusualPorts(n.ip).map((p) => NOX.port(p, protosOf(n.ip, p))).join(', '))}</span></div>` : '') +
    adminOf(n.ip) +
    (n.att_out ? `<div style="color:${LEVEL_RIM[n.lvl_out || 2]}"><b>${esc(NOX.t('level.' + (n.lvl_out || 2)))}</b> · ${esc(NOX.t('graph.attacking', { n: NOX.num(n.att_out) }))}${n.att_none ? '<br>' + esc(NOX.t('graph.att_none', { n: NOX.num(n.att_none), t: NOX.num(n.att_t) })) : ''}${n.why ? '<br>' + esc(NOX.t('why.' + n.why)) : ''}</div>` : '') +
    (n.att_in ? `<div class="bad">${esc(NOX.t('graph.attacked_n', { n: NOX.num(n.att_in) }))}</div>` : '') +
    (n.many ? n.many.slice(0, 6).map((m) => `<div class="mono" style="font-size:11px">${esc(m.ip)} · ${NOX.bytes(m.bytes)}</div>`).join('') : '') +
    `<div class="muted" style="margin-top:6px">${esc(NOX.t(n.many ? 'graph.many_hint' : n.agg ? 'graph.agg_hint' : 'graph.click_hint'))}</div>`;
  // beside the circle, never over it: the node's real place on screen (the picture is scaled into the window)
  tip.hidden = false;
  const svg = $('svg'), ctm = svg.getScreenCTM(), cv = $('canvas').getBoundingClientRect();
  if (!ctm) return;
  const pt = svg.createSVGPoint(); pt.x = n.x; pt.y = n.y;
  const c = pt.matrixTransform(ctm), r = rad(n) * ctm.a + 14;
  const tw = tip.offsetWidth, th = tip.offsetHeight;
  let left = c.x - cv.left + r;
  if (left + tw > cv.width - 8) left = c.x - cv.left - r - tw;     // no room on the right: go left
  left = Math.max(8, left);
  const top = Math.max(8, Math.min(cv.height - th - 8, c.y - cv.top - th / 2));
  tip.style.transform = 'none';
  tip.style.left = left + 'px'; tip.style.top = top + 'px';
}

function adminOf(ip) {
  const l = (S.data.admin || []).filter((x) => x.src === ip || x.dst === ip);
  return l.length ? `<div style="color:#fff"><b>${NOX.esc(NOX.t('graph.admin'))}</b>: ${l.slice(0, 4).map((x) => NOX.esc(adminText(x))).join('<br>')}${l.length > 4 ? ' +' + (l.length - 4) : ''}</div>` : '';
}
function unusualPorts(ip) {
  const ps = new Set(); S.data.edges.forEach((e) => { if (e.a === ip || e.b === ip) (e.unusual || []).forEach((p) => ps.add(p)); });
  return [...ps].sort((a, b) => a - b).slice(0, 8);
}
function viaLabel(v) { return NOX.t('via.' + v, {}) === 'via.' + v ? v : NOX.t('via.' + v); }
function groupLabel(id) { const g = S.data.groups.find((x) => x.id === id); return g ? (g.internet ? NOX.t('graph.internet') : g.label) : id; }
const protosOf = (ip, port) => [...new Set(S.data.edges.filter((e) => (e.a === ip || e.b === ip) && e.protos && e.protos[port]).flatMap((e) => e.protos[port]))].sort();
function portsOf(ip) {
  const ports = {};
  S.data.edges.filter((e) => e.a === ip || e.b === ip).forEach((e) => Object.entries(e.ports).forEach(([p, f]) => { if (+p >= 0) ports[p] = (ports[p] || 0) + f; }));
  return Object.entries(ports).sort((a, b) => b[1] - a[1]);
}

function renderSide() {
  const esc = NOX.esc, d = S.data;
  const sel = S.sel && S.nodes[S.sel];
  if (sel && sel.many) {
    $('selected').innerHTML = `<div style="font-size:18px;font-weight:600;color:#eef3f8;overflow-wrap:anywhere">${esc(sel.name)}</div><div class="muted" style="font-size:13px;margin:4px 0 8px">${esc(NOX.t('graph.many_text', { n: sel.many.length, b: NOX.bytes(sel.bytes) }))}</div>` +
      `<div style="max-height:320px;overflow-y:auto">` + sel.many.map((m) => `<a class="vrow" href="/host/${esc(m.ip)}" target="_blank" rel="noopener" title="${esc(m.rdns || '')}"><span class="mono">${esc(m.ip)}</span><span>${NOX.bytes(m.bytes)}</span></a>`).join('') + '</div>';
  } else if (sel) {
    const links = d.edges.filter((e) => e.a === sel.ip || e.b === sel.ip).length;
    $('selected').innerHTML = `<div style="font-size:18px;font-weight:600;color:#eef3f8">${esc(sel.name)}</div>` +
      `<div class="mono muted" style="font-size:13px;margin:4px 0 8px">${esc(NOX.addr(sel.ip))} · ${esc(groupLabel(sel.g))}</div>` +
      (sel.quiet ? `<div style="font-size:13px;margin:0 0 8px">${esc(NOX.t('graph.signins_none', { a: NOX.ago(d.now - sel.quiet) }))}</div>` : '') +
      `<div class="kv"><div><span>${esc(NOX.t(sel.m365 ? 'graph.signins_k' : 'graph.traffic'))}</span><b>${sel.m365 ? NOX.num(sel.signs || 0) : NOX.bytes(sel.bytes)}</b></div><div><span>${esc(NOX.t('graph.peers'))}</span><b>${links}</b></div>` +
      `<div class="b"><span>${esc(NOX.t('graph.attacking_k'))}</span><b>${NOX.num(sel.att_out)}</b></div><div class="b"><span>${esc(NOX.t('graph.attacked_k'))}</span><b>${NOX.num(sel.att_in)}</b></div></div>` +
      `<a class="btn" style="width:100%;margin:10px 0" href="/host/${esc(sel.ip)}" target="_blank" rel="noopener">${esc(NOX.t('graph.open_host'))} ↗</a>` +
      `<div class="muted" style="font-size:12px;margin-bottom:6px">${esc(NOX.t('graph.ports'))}</div><div class="chips">` +
      portsOf(sel.ip).slice(0, 8).map(([p, f]) => `<span class="chip" style="border-color:${NOX.CATS[NOX.cat(p)].color}">${esc(NOX.port(p, protosOf(sel.ip, p)))} · ${NOX.num(f)}</span>`).join('') + '</div>';
  } else {
    $('selected').innerHTML = `<p class="muted" style="margin:0;font-size:13px;line-height:1.5">${esc(NOX.t('graph.selected_hint'))}</p>`;
  }
  const att = d.nodes.filter((n) => n.att_out).sort((a, b) => (b.lvl_out || 0) - (a.lvl_out || 0) || b.att_out - a.att_out);
  const vic = d.nodes.filter((n) => n.att_in).sort((a, b) => (b.lvl_in || 0) - (a.lvl_in || 0) || b.att_in - a.att_in);
  const item = (n, what, lvl) => `<button class="listbtn" data-pick="${esc(n.ip)}" style="border-left:4px solid ${LEVEL[lvl || 2]}"><span><span style="font-size:13px;font-weight:600">${esc(n.name)}</span><small>${esc(NOX.addr(n.ip))}</small></span><span class="what">${esc(what)}</span></button>`;
  // findings in the logs; the card is there only when there is something to show
  const fs = d.findings || [], frow = (f) => `<button class="frow"${f.ip ? ` data-pick="${esc(f.ip)}"` : ''} title="${esc(f.sample || f.text)}"><span><b>${esc(f.name)}</b><small>${esc(NOX.time(f.last))}${f.count > 1 ? ' · ' + NOX.num(f.count) + '×' : ''}</small></span>` +
    `<span>${esc(NOX.t('find.' + f.type))}${f.ip || f.source === 'ALL_SOURCES' ? '' : ' · ' + esc(NOX.t('find.unlinked'))}</span></button>`;
  $('findCard').hidden = !fs.length;
  $('finds').innerHTML = fs.slice(0, 4).map(frow).join('') + (fs.length > 4 ? `<details${S.findsOpen ? ' open' : ''}><summary>${esc(NOX.t('find.more', { n: fs.length - 4 }))}</summary>${fs.slice(4).map(frow).join('')}</details>` : '');
  const zs = d.zabbix || [], zrow = (f) => `<button class="frow"${f.ip ? ` data-pick="${esc(f.ip)}"` : ''} title="${esc(f.text)}"><span><b>${esc(f.name)}</b><small>${esc(NOX.ago(d.now - f.first))}</small></span>` +
    `<span><span style="color:${PROB}">${esc(NOX.t('zbx.sev' + (f.severity || 0)))}</span> · ${esc(f.text.slice(0, 90))}${f.ip ? '' : ' · ' + esc(NOX.t('find.unlinked'))}</span></button>`;
  $('zbxCard').hidden = !zs.length;
  $('zbx').innerHTML = zs.slice(0, 4).map(zrow).join('') + (zs.length > 4 ? `<details${S.zbxOpen ? ' open' : ''}><summary>${esc(NOX.t('find.more', { n: zs.length - 4 }))}</summary>${zs.slice(4).map(zrow).join('')}</details>` : '');
  $('attackers').innerHTML = att.length ? att.map((n) => {
    const t = n.att_t || 0;
    return item(n, NOX.t('level.' + (n.lvl_out || 2)) + ' · ' + NOX.t(t === 1 ? 'graph.att_one' : 'graph.att_many', { n: NOX.num(n.att_out), t }), n.lvl_out);
  }).join('') : `<p class="muted" style="margin:0 0 6px;font-size:13px">${esc(NOX.t('graph.none'))}</p>`;
  // the attacked: one line per network, opened on demand; a handful is listed as is
  const tries = (k) => NOX.t(k === 1 ? 'graph.attempt_one' : 'graph.attempts', { n: NOX.num(k) });
  const nets = {}; vic.forEach((n) => { (nets[n.g] = nets[n.g] || []).push(n); });
  $('victims').innerHTML = !vic.length ? `<p class="muted" style="margin:0;font-size:13px">${esc(NOX.t('graph.none'))}</p>` :
    vic.length <= 3 ? vic.map((n) => item(n, tries(n.att_in), n.lvl_in)).join('') :
      Object.entries(nets).sort((a, b) => b[1].length - a[1].length).map(([g, ns]) => {
        const label = groupLabel(g), short = label.includes(' · ') ? label.split(' · ').slice(1).join(' · ') : label;
        return `<details class="vnet" data-vnet="${esc(g)}"${S.openNets.has(g) ? ' open' : ''} style="border-left:4px solid ${LEVEL[Math.max(...ns.map((n) => n.lvl_in || 2))]}">` +
          `<summary><b>${esc(short)}</b><small>${esc(NOX.t(ns.length === 1 ? 'graph.host_one' : 'graph.hosts_n', { n: ns.length }))} · ${esc(tries(ns.reduce((t, n) => t + n.att_in, 0)))}</small></summary>` +
          ns.map((n) => `<button class="vrow" data-pick="${esc(n.ip)}" title="${esc(NOX.addr(n.ip))}"><span>${esc(n.name)}</span><span>${NOX.num(n.att_in)}</span></button>`).join('') + '</details>';
      }).join('');
}

// rewrite a drop-down only when its entries changed, or a refresh would close it while open
function fill(sel, html) { if (sel.dataset.html !== html) { sel.innerHTML = html; sel.dataset.html = html; } }

function renderFilters() {
  const d = S.data, esc = NOX.esc;
  // one list: named networks first, then the Internet, then networks known only by address
  const named = d.groups.filter((g) => !g.internet && g.label.includes(' · ')).map((g) => [g.id, g.label.split(' · ').slice(1).join(' · ')]);
  const other = d.groups.filter((g) => !g.internet && !g.label.includes(' · ')).map((g) => [g.id, g.id]);
  const inet = d.groups.filter((g) => g.internet).map((g) => [g.id, NOX.t('graph.internet')]);
  const opts = (list) => list.map(([v, l]) => `<option value="${esc(v)}"${S.group === v ? ' selected' : ''}>${esc(l)}</option>`).join('');
  const sites = [...new Set(d.groups.map((g) => g.site).filter(Boolean))].sort().filter((x) => d.groups.filter((g) => g.site === x).length > 1).map((x) => ['site:' + x, x]);
  if (S.group.startsWith('site:') && !sites.some((x) => x[0] === S.group)) S.group = 'all';
  fill($('groups'), opts([['all', NOX.t('graph.all_nets')]]) + (sites.length ? `<optgroup label="${esc(NOX.t('graph.sites'))}">${opts(sites)}</optgroup>` : '') + opts(named.concat(inet)) + (other.length ? `<optgroup label="${esc(NOX.t('graph.other_nets'))}">${opts(other)}</optgroup>` : ''));
  $('groups').value = S.group; $('groups').classList.toggle('on', S.group !== 'all');
  $('windows').innerHTML = WINDOWS.map(([v, l]) => `<button class="pill${S.win === v ? ' on' : ''}" data-win="${v}">${l}</button>`).join('');
  $('onlyAtt').classList.toggle('on', S.onlyAtt);
  fill($('inet'), [['top', 'graph.inet_top'], ['net16', 'graph.inet_net16'], ['hidden', 'graph.inet_hidden']]
    .map(([v, k]) => `<option value="${v}">${esc(NOX.t('graph.internet') + ': ' + NOX.t(k))}</option>`).join(''));
  $('inet').value = S.inet;
  fill($('byState'), ['off', 'ring', 'separate', 'panels'].map((v) => `<option value="${v}">${esc(NOX.t('graph.by_state') + ': ' + NOX.t('graph.by_state_' + v))}</option>`).join(''));
  $('byState').value = S.by;
  $('showMon').classList.toggle('on', S.showMon);
  const bl = d.baseline || {}, on = $('onlyNew');
  on.hidden = !bl.enabled || !!bl.learning;        // while learning, the status box says so instead
  $('learn').hidden = !bl.learning; $('learn').textContent = bl.learning ? NOX.t('graph.learning', { n: bl.days_left }) : ''; $('learn').title = bl.learning ? NOX.t('graph.learning_hint', { n: bl.days_left }) : '';
  on.textContent = bl.new ? NOX.t('graph.unusual_n', { n: bl.new }) : NOX.t('graph.unusual'); on.title = NOX.t('graph.unusual_hint') + ((d.admin || []).length ? '\n' + NOX.t('graph.admin') + ': ' + d.admin.slice(0, 5).map(adminText).join('; ') : '');
  if (on.hidden) S.onlyNew = false;
  on.classList.toggle('on', S.onlyNew);
  const rb = $('routed'), hasR = !!routing();
  rb.disabled = !hasR; rb.title = NOX.t(hasR ? 'graph.routed_hint' : 'graph.routed_none');
  rb.classList.toggle('on', S.routed && hasR);
  $('legend').innerHTML = NOX.CATS.map((c, i) => (i === NOX.SIGNINS && !S.data.nodes.some((n) => n.m365)) ? '' : `<button class="lg${S.hideCats.has(i) ? ' off' : ''}" data-cat="${i}" aria-pressed="${!S.hideCats.has(i)}" title="${esc(NOX.t('graph.legend_hint'))}"><i style="background:${c.color}"></i>${esc(NOX.t(c.key))}</button>`).join('') +
    `<span><i style="height:0;border-top:3px dashed #ff5a5f;background:none"></i>${esc(NOX.t('graph.attack'))}</span>` +
    `<button class="lg${S.hideWebInet ? ' on' : ''}" id="webInet" aria-pressed="${S.hideWebInet}">${esc(NOX.t('graph.hide_web_inet'))}</button>`;
}

// ---- data -----------------------------------------------------------------
let loading = false, again = false;
function held() { return !!(S.hover || S.hoverRouter || S.menu || S.drag); }
// After a scan or a burst of unusual traffic the networks are small again, but still stand where it pushed them. Then
// everything is laid out anew, once, if that makes the drawing clearly smaller; not while you look closely or point.
function tidyUp() {
  if (!S.tidyDue || S.view || held() || !S.vb) return;
  S.tidyDue = false;
  const size = () => Math.max(S.vb.w, S.vb.h * aspect()), before = size(), old = {};
  ['gpos', 'gposR', 'rel', 'core', 'gR', 'gLaid', 'fit', 'gB', 'slots', 'cols', 'blocks', 'bigSince'].forEach((k) => { old[k] = structuredClone(S[k]); });
  fresh(); prepare(true);
  if (size() > before * 0.9) { Object.assign(S, old); prepare(false); }
}
function apply(full) {
  if (!S.next) return;
  S.raw = S.next; S.data = shape(S.raw); S.next = null;
  prepare(!!full); tidyUp();
  renderFilters(); render();
  $('clock').textContent = NOX.t('graph.updated', { t: NOX.clock(S.data.now) });
  if (S.data.site) $('title').textContent = 'Aurum NOX · ' + S.data.site;
}
function setHeld(on) {
  S.held = on;
  $('liveLabel').textContent = NOX.t(!S.live ? 'graph.paused' : (on ? 'graph.held' : 'graph.live'));
  $('live').classList.toggle('paused', !S.live || on);
}
async function load(full) {
  if (loading) { again = true; return; }
  loading = true;
  try {
    S.next = await NOX.api('/api/graph?window=' + S.win + '&inet=' + S.inet);
    $('live').classList.remove('down');
    if (held() && !full && S.data) setHeld(true);   // keep the picture still while you look at it
    else apply(full);
  } catch (e) {
    $('live').classList.add('down');
  } finally {
    loading = false;
    if (again) { again = false; setTimeout(load, 200); }
  }
}
let release = null;
function unhold() {
  clearTimeout(release);
  release = setTimeout(() => { if (!held()) { setHeld(false); apply(false); } }, 1500);
}

let soon = null;
function schedule(ms) { if (!S.live) return; clearTimeout(soon); soon = setTimeout(load, ms); }

function connect() {
  // a new host, a login or an alarm is shown right away
  NOX.live((msg) => schedule(msg.type === 'tick' ? 50 : 400), () => schedule(0), (up) => $('live').classList.toggle('down', !up));
}

// ---- right-click menu ------------------------------------------------------
async function openMenu(ip, x, y) {
  const n = S.nodes[ip]; if (!n) return;
  const esc = NOX.esc, t = NOX.t, m = $('menu');
  let info = { role: n.role || '', ignored: false, fixed_name: '' };
  try { const h = await NOX.api('/api/host/' + encodeURIComponent(ip) + '?window=60'); info = h.host; } catch (e) { /* use graph data */ }
  S.menu = ip; $('tip').hidden = true;
  if (n.m365) {
    m.innerHTML = `<div class="mh">${esc(n.name)}<small>${esc(t('graph.m365'))}</small></div><a class="mi" href="/host/${esc(ip)}" target="_blank" rel="noopener">${esc(t('menu.open'))} ↗</a>` +
      `<a class="mi" href="/objects#tenants">${esc(t('menu.tenant'))}</a>`;
    m.onclick = null; m.hidden = false; const b = $('canvas').getBoundingClientRect(); m.style.left = Math.min(x - b.left, b.width - 280) + 'px'; m.style.top = Math.min(y - b.top, b.height - m.offsetHeight - 8) + 'px'; return;
  }
  const roles = [['monitoring', 'role.monitoring'], ['router', 'role.router'], ['scanner', 'role.scanner']];
  m.innerHTML = `<div class="mh">${esc(n.name)}<small>${esc(ip)}</small></div>` +
    `<a class="mi" href="/host/${esc(ip)}" target="_blank" rel="noopener">${esc(t('menu.open'))} ↗</a>` +
    `<div class="mi" data-act="rename">${esc(t('menu.rename'))}…</div>` +
    `<div class="mrename" hidden><input type="text" id="menuName" maxlength="64" value="${esc(info.fixed_name || '')}" placeholder="${esc(n.name)}"><button class="btn small primary" data-act="saveName">${esc(t('set.save'))}</button></div>` +
    `<div class="msep">${esc(t('role.label'))}</div>` +
    roles.map(([r, k]) => `<div class="mi${info.role === r ? ' on' : ''}" data-act="role" data-role="${info.role === r ? '' : r}">${info.role === r ? '✓ ' : ''}${esc(t(k))}<small>${esc(t(k + '_hint'))}</small></div>`).join('') +
    `<div class="msep"></div>` +
    (n.unusual ? `<div class="mi" data-act="normal">${esc(t('menu.normal'))}<small>${esc(t('menu.normal_hint'))}</small></div>` : '') +
    (n.finds ? `<div class="mi" data-act="dismissFinds">${esc(t('menu.dismiss_finds'))}<small>${esc(t('menu.dismiss_finds_hint'))}</small></div>` : '') +
    (n.att_out ? `<div class="mi" data-act="dismiss">${esc(t('menu.dismiss'))}<small>${esc(t('menu.dismiss_hint'))}</small></div>` : '') +
    (info.hypervisor ? `<div class="mi" data-act="notHv">${esc(t('menu.not_hv'))}<small>${esc(t('menu.not_hv_hint'))}</small></div>`
      : `<div class="mi" data-act="hvOn">${esc(t('menu.host_is_hv'))}<small>${esc(t('menu.host_is_hv_hint'))}</small></div>`) +
    (!info.hypervisor && (S.data.hypervisors || []).length ? `<div class="msep">${esc(t('menu.runs_on'))}</div>` +
      (S.data.hypervisors || []).filter((h) => h.id !== ip).map((h) => `<div class="mi${info.runs_on === h.name && info.vm_manual ? ' on' : ''}" data-act="runsOn" data-hv="${esc(h.id)}">${info.runs_on === h.name ? '✓ ' : ''}${esc(h.name)}${h.platform ? ' · ' + esc(h.platform) : ''}</div>`).join('') +
      `<div class="mi" data-act="runsAuto">${!info.vm_manual ? '✓ ' : ''}${esc(t('menu.runs_auto'))}</div>` +
      `<div class="mi" data-act="runsNone">${esc(t('menu.runs_none'))}</div>` : '') +
    `<div class="mi" data-act="ignore" data-on="${info.ignored ? '' : '1'}">${esc(t(info.ignored ? 'menu.unignore' : 'menu.ignore'))}<small>${esc(t('menu.ignore_hint'))}</small></div>`;
  m.hidden = false;
  const r = $('canvas').getBoundingClientRect();
  m.style.left = Math.min(x - r.left, r.width - 280) + 'px';
  m.style.top = Math.min(y - r.top, r.height - m.offsetHeight - 8) + 'px';
  m.onclick = async (ev) => {
    const it = ev.target.closest('[data-act]'); if (!it) return;
    const act = it.dataset.act;
    if (act === 'rename') { m.querySelector('.mrename').hidden = false; $('menuName').focus(); return; }
    let body = null;
    if (act === 'saveName') body = { name: $('menuName').value };
    if (act === 'role') body = { role: it.dataset.role };
    if (act === 'ignore') body = { ignore: !!it.dataset.on };
    if (act === 'dismiss') body = { dismiss: true };
    if (act === 'dismissFinds') body = { dismiss_findings: true };
    if (act === 'normal') body = { normal: true };
    if (act === 'hvOn') body = { hypervisor: true };
    if (act === 'runsOn') body = { runs_on: it.dataset.hv };
    if (act === 'runsAuto') body = { runs_on: null };
    if (act === 'runsNone') body = { runs_on: '' };
    if (act === 'notHv') {
      try { await NOX.post('/api/hosts/' + encodeURIComponent(ip), { hypervisor: false }); } catch (e) { alertLine(e.message); }
      S.gposR = {}; closeMenu(); load(); return;
    }
    if (!body) return;
    try { await NOX.post('/api/hosts/' + encodeURIComponent(ip), body); } catch (e) { alertLine(e.message); }
    closeMenu(); load();
  };
  $('menuName') && $('menuName').addEventListener('keydown', (ev) => { if (ev.key === 'Enter') m.querySelector('[data-act=saveName]').click(); });
}
function closeMenu() {
  if (!S.menu) return;
  S.menu = null; $('menu').hidden = true; unhold();
}
function alertLine(msg) { $('clock').textContent = msg; }

// ---- zoom and pan ---------------------------------------------------------
function svgPoint(ev) {
  const svg = $('svg'), pt = svg.createSVGPoint();
  pt.x = ev.clientX; pt.y = ev.clientY;
  return pt.matrixTransform(svg.getScreenCTM().inverse());
}
function setView(v) {
  const full = S.vb, aspect = full.h / full.w;
  let w = Math.max(120, Math.min(full.w * 1.5, v.w)), h = w * aspect;
  if (v.h > h) { h = Math.min(full.h * 1.5, v.h); w = h / aspect; }
  const cx = v.x + v.w / 2, cy = v.y + v.h / 2;
  S.view = (w >= full.w * 0.98 && Math.abs(cx - (full.x + full.w / 2)) < 1 && Math.abs(cy - (full.y + full.h / 2)) < 1) ? null : { x: cx - w / 2, y: cy - h / 2, w, h };
  renderSoon();
}
function zoomAt(p, factor) {
  const v = curVB(), w = v.w * factor, h = v.h * factor;
  setView({ x: p.x - (p.x - v.x) * factor, y: p.y - (p.y - v.y) * factor, w, h });
}
function pickArea(on) { S.picking = on; $('areaZoom').setAttribute('aria-pressed', on ? 'true' : 'false'); $('areaZoom').classList.toggle('on', on); $('svg').style.cursor = on ? 'crosshair' : ''; }
function bindZoom() {
  const svg = $('svg');
  svg.addEventListener('wheel', (ev) => {
    ev.preventDefault();
    zoomAt(svgPoint(ev), ev.deltaY > 0 ? 1.18 : 1 / 1.18);
  }, { passive: false });
  svg.addEventListener('mousedown', (ev) => {
    const area = ev.shiftKey || S.picking;
    if (ev.button !== 0 || (!area && ev.target.closest('[data-ip]'))) return;
    const p = svgPoint(ev);
    S.drag = area ? { sel: { x0: p.x, y0: p.y, x1: p.x, y1: p.y } } : { pan: { x: ev.clientX, y: ev.clientY, v: Object.assign({}, curVB()) }, moved: false };
    ev.preventDefault();
  });
  window.addEventListener('mousemove', (ev) => {
    if (!S.drag) return;
    if (S.drag.sel) { const p = svgPoint(ev); S.drag.sel.x1 = p.x; S.drag.sel.y1 = p.y; renderSoon(); return; }
    const d = S.drag.pan, r = svg.getBoundingClientRect(), k = d.v.w / r.width;
    const dx = (ev.clientX - d.x) * k, dy = (ev.clientY - d.y) * k;
    if (Math.abs(dx) + Math.abs(dy) > 2) S.drag.moved = true;
    S.view = { x: d.v.x - dx, y: d.v.y - dy, w: d.v.w, h: d.v.h };
    renderSoon();
  });
  window.addEventListener('mouseup', () => {
    if (!S.drag) return;
    const d = S.drag; S.drag = null;
    if (d.sel) {
      const r = d.sel, w = Math.abs(r.x1 - r.x0), h = Math.abs(r.y1 - r.y0);
      if (w > 20 && h > 20) setView({ x: Math.min(r.x0, r.x1), y: Math.min(r.y0, r.y1), w, h }); else render();
    }
    if (d.sel) { S.noClick = true; setTimeout(() => { S.noClick = false; }, 0); pickArea(false); }      // the click that ends it opens nothing
    if (d.moved) S.justPanned = true;
    unhold();
  });
  svg.addEventListener('click', (ev) => { if (S.noClick) { ev.preventDefault(); ev.stopPropagation(); } }, true);
  $('areaZoom').onclick = () => pickArea(!S.picking);
  document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape' && (S.picking || (S.drag && S.drag.sel))) { S.drag = null; pickArea(false); render(); } });
  svg.addEventListener('click', (ev) => {     // the name of a site zooms to it
    const t = ev.target.closest('[data-site]'), b = t && S.siteBox[t.dataset.site]; if (b) setView(b);
  });
  svg.addEventListener('dblclick', (ev) => {
    const c = ev.target.closest('[data-gcircle]');
    const g = c && S.groups[c.dataset.gcircle];
    if (!g) return;
    setView({ x: g.x - halfW(g) - 30, y: g.y - halfH(g) - 40, w: (halfW(g) + 30) * 2, h: (halfH(g) + 40) * 2 });
  });
  $('resetZoom').onclick = () => { S.view = null; render(); };
}

function pickGroup(id) {   // choosing a group also zooms to it
  S.group = id; S.sel = null; renderFilters();
  const g = S.groups[id];
  if (id.startsWith('site:')) {
    const gs = Object.values(S.groups).filter((c) => c.site === id.slice(5)); if (!gs.length) { S.view = null; render(); return; }
    gs.push(...Object.values(S.nodes).filter((n) => n.m365 && n.site === id.slice(5)).map((n) => ({ x: n.x, y: n.y, R: 60 })));      // its tenant, over in the Internet
    const x0 = Math.min(...gs.map((c) => c.x - halfW(c))), x1 = Math.max(...gs.map((c) => c.x + halfW(c))), y0 = Math.min(...gs.map((c) => c.y - halfH(c))), y1 = Math.max(...gs.map((c) => c.y + halfH(c)));
    setView({ x: x0 - 50, y: y0 - 70, w: x1 - x0 + 100, h: y1 - y0 + 110 });
  } else if (g && id !== 'all') setView({ x: g.x - halfW(g) - 30, y: g.y - halfH(g) - 40, w: (halfW(g) + 30) * 2, h: (halfH(g) + 40) * 2 });
  else { S.view = null; render(); }
}

function bind() {
  document.addEventListener('click', (ev) => {
    if (S.menu && !ev.target.closest('#menu')) closeMenu();
    const lg = ev.target.closest('#legend .lg');
    if (lg) {
      if (lg.id === 'webInet') S.hideWebInet = !S.hideWebInet;
      else { const c = +lg.dataset.cat; if (S.hideCats.has(c)) S.hideCats.delete(c); else S.hideCats.add(c); }
      try { localStorage.setItem('aunox.filters', JSON.stringify({ cats: [...S.hideCats], webInet: S.hideWebInet })); } catch (e) { /* optional */ }
      renderFilters(); render(); return;
    }
    const t = ev.target.closest('[data-win],[data-pick],[data-bg]');
    if (!t) return;
    if (t.dataset.win) { S.win = +t.dataset.win; load(); }
    else if (t.dataset.pick) { S.sel = t.dataset.pick; render(); }
    else if (t.dataset.bg) { if (S.justPanned) { S.justPanned = false; return; } S.sel = null; render(); }
  });
  $('svg').addEventListener('click', (ev) => {
    const a = ev.target.closest('a[data-ip]');
    if (a) { S.sel = a.dataset.ip; renderSide(); }   // the link itself opens the host page in a new tab
    const m = ev.target.closest('[data-many]'); if (m) { S.sel = m.dataset.ip; render(); }
  });
  $('svg').addEventListener('mouseover', (ev) => {
    const a = ev.target.closest('[data-ip]'), rr = ev.target.closest('[data-router]');
    const ip = a ? a.dataset.ip : null, rid = rr ? rr.dataset.router : null;
    if (ip !== S.hover || rid !== S.hoverRouter) { S.hover = ip; S.hoverRouter = rid; renderSoon(); if (!ip && !rid) unhold(); }
  });
  $('svg').addEventListener('mouseleave', () => { if (S.hover || S.hoverRouter) { S.hover = null; S.hoverRouter = null; render(); unhold(); } });
  $('svg').addEventListener('contextmenu', (ev) => {
    const gc = ev.target.closest('[data-gcircle]');
    if (gc && !ev.target.closest('[data-ip]')) { ev.preventDefault(); openGroupMenu(gc.dataset.gcircle, ev.clientX, ev.clientY); return; }
    const rtr = ev.target.closest('[data-router]');
    if (rtr) { ev.preventDefault(); openRouterMenu(rtr.dataset.router, ev.clientX, ev.clientY); return; }
    const a = ev.target.closest('[data-ip]');
    if (!a || a.dataset.agg) return;
    ev.preventDefault();
    openMenu(a.dataset.ip, ev.clientX, ev.clientY);
  });
  document.addEventListener('keydown', (ev) => { if (ev.key === 'Escape') closeMenu(); });
  $('zbx').addEventListener('toggle', (ev) => { S.zbxOpen = ev.target.open; }, true);
  $('finds').addEventListener('toggle', (ev) => { S.findsOpen = ev.target.open; }, true);
  $('victims').addEventListener('toggle', (ev) => { const g = ev.target.dataset.vnet; if (g) S.openNets[ev.target.open ? 'add' : 'delete'](g); }, true);
  const find = $('find'); find.placeholder = NOX.t('graph.find_ph'); find.title = NOX.t('graph.find_hint');
  find.oninput = () => { S.q = find.value; S.sel = null; renderSoon(); };
  find.onkeydown = (ev) => {
    if (ev.key === 'Escape') { find.value = ''; S.q = ''; find.blur(); renderSoon(); }
    if (ev.key === 'Enter') {     // zoom to what was found
      const ns = [...(matches() || new Map()).keys()].map((ip) => S.nodes[ip]).filter((n) => n && n.x != null); if (!ns.length) return;
      const x0 = Math.min(...ns.map((n) => n.x)) - 120, x1 = Math.max(...ns.map((n) => n.x)) + 120, y0 = Math.min(...ns.map((n) => n.y)) - 90, y1 = Math.max(...ns.map((n) => n.y)) + 90;
      setView({ x: x0, y: y0, w: x1 - x0, h: y1 - y0 });
    }
  };
  document.addEventListener('keydown', (ev) => { if (ev.key === '/' && !/INPUT|SELECT|TEXTAREA/.test(document.activeElement.tagName)) { ev.preventDefault(); find.focus(); } });
  $('groups').onchange = () => pickGroup($('groups').value);
  $('inet').onchange = () => { S.inet = $('inet').value; try { localStorage.setItem('aunox.inet', S.inet); } catch (e) { /* optional */ } fresh(); load(true); };
  $('byState').onchange = () => { S.by = $('byState').value; try { localStorage.setItem('aunox.bystate', S.by); } catch (e) { /* optional */ } if (S.raw) S.data = shape(S.raw); fresh(); prepare(true); renderFilters(); render(); };
  $('showMon').onclick = () => { S.showMon = !S.showMon; try { localStorage.setItem('aunox.mon', S.showMon ? '1' : ''); } catch (e) { /* optional */ } renderFilters(); render(); };
  $('onlyAtt').onclick = () => { S.onlyAtt = !S.onlyAtt; renderFilters(); render(); };
  $('onlyNew').oncontextmenu = (ev) => { ev.preventDefault(); if (S.data) openUnusualMenu(); };
  $('onlyNew').onclick = () => { S.onlyNew = !S.onlyNew; renderFilters(); render(); };
  $('routed').onclick = () => {
    S.routed = !S.routed;
    try { localStorage.setItem('aunox.routed', S.routed ? '1' : ''); } catch (e) { /* optional */ }
    S.view = null; prepare(false); renderFilters(); render();
  };
  $('tidy').onclick = () => { fresh(); prepare(true); render(); };
  $('pause').onclick = () => {
    S.live = !S.live;
    $('pause').textContent = NOX.t(S.live ? 'graph.pause' : 'graph.resume');
    setHeld(false);
    if (S.live) load();
  };
}

(async function start() {
  await NOX.init();
  NOX.langSwitch($('lang'));
  $('liveLabel').textContent = NOX.t('graph.live');
  try {
    S.inet = localStorage.getItem('aunox.inet') || 'top'; S.showMon = !!localStorage.getItem('aunox.mon'); S.routed = !!localStorage.getItem('aunox.routed');
    const by = localStorage.getItem('aunox.bystate'); if (['off', 'ring', 'separate', 'panels'].includes(by)) S.by = by;
    const f = JSON.parse(localStorage.getItem('aunox.filters') || '{}'); S.hideCats = new Set(f.cats || []); S.hideWebInet = !!f.webInet;
  } catch (e) { /* optional */ }
  loadPos(); bind(); bindZoom(); S.tidyDue = true;
  await load(Object.keys(S.routed ? S.gposR : S.gpos).length === 0);
  connect();
  setInterval(() => { if (!document.hidden) schedule(0); }, 30000);   // safety refresh if the live stream is cut
})();
