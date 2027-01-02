// Host page: identity, key figures, chart, peers, ports, problems, events.
'use strict';

const H = { ip: decodeURIComponent(location.pathname.split('/').pop()), win: 480, data: null };
const $ = (id) => document.getElementById(id);
const WINDOWS = [[60, '1 h'], [480, '8 h'], [1440, '24 h']];
const EV_COLORS = { login_fail: '#ff5a5f', alarm: '#ff5a5f', alarm_end: '#8b9ab0', login_ok: '#2fbf71', login: '#ffb347', dhcp: '#5aa9ff', restart: '#ffd84a', new_behaviour: '#ffffff' };

function dotStyle(p) {
  const live = p.problems.filter((a) => (a.live || (a.active && a.level > 2)) && !a.detail.dismissed);   // coloured only while it lasts or waits for you
  const col = (list) => (list.length ? (Math.max(...list.map((a) => a.level)) === 1 ? '#ff8c2e' : '#ff3b41') : '');
  const out = col(live.filter((a) => a.src === H.ip)), inn = col(live.filter((a) => a.src !== H.ip));
  const core = out || '#2fbf71', rim = inn || core;
  return `radial-gradient(circle,${core} 0%,${core} 58%,${rim} 62%)`;
}

function render() {
  const p = H.data, h = p.host, k = p.kpis, esc = NOX.esc, t = NOX.t;
  document.title = 'Aurum NOX · ' + h.name;
  $('name').textContent = h.name;
  $('ident').textContent = [NOX.addr(h.ip), h.rdns && h.rdns.status === 'ok' ? h.rdns.name : '', h.mac, h.group, h.runs_on ? t('host.runs_on', { h: h.runs_on }) : ''].filter(Boolean).join(' · ');
  if (h.rdns) $('ident').title = t(h.rdns.status === 'ok' ? 'host.rdns_ok' : 'host.rdns_none', { c: NOX.dateTime(h.rdns.checked), e: NOX.dateTime(h.rdns.expires) });
  $('dot').style.background = dotStyle(p);
  const active = p.problems.filter((a) => a.active && !a.detail.dismissed);
  let badges = '';
  if (active.length) badges += `<span class="badge bad">${esc(t(!active.some((a) => a.live) ? 'host.badge_open' : active.some((a) => a.src === H.ip) ? 'host.badge_attacking' : 'host.badge_attacked', { n: active.length }))}</span>`;
  if (h.role) badges += `<span class="badge">${esc(t('host.role', { r: t('role.' + h.role) }))}</span>`;
  if (h.ignored) badges += `<span class="badge">${esc(t('host.ignored'))}</span>`;
  if (h.first_seen) badges += `<span class="badge">${esc(t('graph.first_seen'))}: ${esc(NOX.dateTime(h.first_seen))}${h.first_via ? ' · ' + esc(t('via.' + h.first_via)) : ''}</span>`;
  badges += `<span class="badge mono">${esc(t('graph.updated', { t: NOX.clock(p.now) }))}</span>`;
  $('badges').innerHTML = badges;
  $('windows').innerHTML = WINDOWS.map(([v, l]) => `<button class="pill${H.win === v ? ' on' : ''}" data-win="${v}">${l}</button>`).join('');

  const span = WINDOWS.find((w) => w[0] === H.win)[1];
  const kp = [
    { l: t('host.k_conns', { w: span }), v: NOX.num(k.conns), n: t('host.k_conns_n', { n: NOX.num(k.conns / Math.max(1, p.window_min)) }) },
    { l: t('host.k_bw'), v: NOX.bps(k.bps_avg), n: t('host.k_bw_n', { v: NOX.bps(k.bps_peak) }) },
    { l: t('host.k_peers'), v: NOX.num(k.peers), n: '' },
    { l: t('host.k_ports'), v: NOX.num(k.ports), n: k.top_ports.map((x) => NOX.port(x, (p.ports.find((y) => y.port === x) || {}).protos)).join(', ') + (k.ports > 4 ? ' …' : '') },
    { l: t('host.k_failed'), v: NOX.num(k.failed_logins_2h), n: t('host.k_failed_n'), warn: k.failed_logins_2h > 0 },
    { l: t('host.k_alarms'), v: NOX.num(k.alarms), n: t('host.k_alarms_n', { n: k.alarm_sources }), warn: k.alarms > 0 }
  ];
  $('kpis').innerHTML = kp.map((x) => `<div class="kpi${x.warn ? ' warn' : ''}"><div class="l">${esc(x.l)}</div><div class="v">${esc(x.v)}</div><div class="n">${esc(x.n)}</div></div>`).join('');

  $('chartTitle').textContent = t('host.chart', { w: span, s: Math.round(p.step_s / 60) });
  if (!p.tenant) chart(p);

  $('peers').innerHTML = `<thead><tr><th>${esc(t('host.c_host'))}</th><th>${esc(t('host.c_group'))}</th><th>${esc(t('host.c_dir'))}</th><th>${esc(t('graph.ports'))}</th><th class="r">${esc(t('graph.connections'))}</th><th class="r">${esc(t('host.c_bw'))}</th><th>${esc(t('host.c_last'))}</th></tr></thead><tbody>` +
    (p.peers.length ? p.peers.map((x) => `<tr><td><a href="/host/${esc(x.ip)}" style="color:${x.bad ? '#ff9a9c' : '#eef3f8'};font-weight:600;text-decoration:none">${esc(x.name)}</a><div class="mono muted" style="font-size:11px">${esc(NOX.addr(x.ip))}${x.rdns && x.name === x.ip ? ' · ' + esc(NOX.shortName(x.rdns)) : ''}${x.bad ? ` <span style="color:#ff9a9c">● ${esc(t('host.peer_' + x.bad))}</span>` : ''}${x.unusual ? ` <span style="color:#ffffff" title="${esc(t('host.unusual_hint'))}">● ${esc(t('host.unusual'))}</span>` : ''}</div></td>` +
      `<td class="muted">${esc(x.group)}</td><td class="muted">${esc(t('dir.' + x.dir))}</td><td class="mono" style="font-size:12px">${esc(x.ports.map((y) => NOX.port(y, (x.protos || {})[y])).join(', '))}</td>` +
      `<td class="r mono">${NOX.num(x.conns)}</td><td class="r mono">${NOX.bps(x.bps)}</td><td class="muted" style="font-size:12px">${esc(NOX.ago(p.now - x.last))}</td></tr>`).join('')
      : `<tr><td colspan="7" class="muted">${esc(t('host.no_peers'))}</td></tr>`) + '</tbody>';

  const maxP = Math.max(1, ...p.ports.map((x) => x.conns)), total = p.ports.reduce((a, x) => a + x.conns, 0) || 1;
  $('ports').innerHTML = p.ports.length ? p.ports.map((x) => `<div style="display:grid;grid-template-columns:130px minmax(0,1fr) 90px;gap:12px;align-items:center;margin-bottom:10px">` +
    `<span class="mono" style="font-size:13px">${esc(NOX.port(x.port, x.protos))}</span><span class="bar"><i style="width:${(x.conns / maxP * 100).toFixed(1)}%;background:${NOX.CATS[NOX.cat(x.port)].color}"></i></span>` +
    `<span class="mono muted" style="text-align:right;font-size:12px">${NOX.num(x.conns)} · ${Math.round(x.conns / total * 100)}%</span></div>`).join('') : `<p class="muted" style="margin:0">${esc(t('host.no_peers'))}</p>`;

  $('problemsCard').classList.toggle('badc', p.problems.some((a) => a.active && !a.detail.dismissed));
  $('problemsTitle').style.color = $('problemsCard').classList.contains('badc') ? '#ffb3b5' : '';
  $('problems').innerHTML = p.problems.length ? p.problems.map((a) => {
    const tn = a.detail.target_names || [], role = (a.site ? a.site + ' · ' : '') + (a.src === H.ip ? (tn.length && Object.keys(a.targets).every((x) => x === '?') ? t('host.p_against', { n: tn.join(', ') }) : t('host.p_from_here', { n: Object.keys(a.targets).length })) : t('host.p_from', { name: a.src_name, ip: a.src }));
    const extra = a.rule === 'account_attack' ? t('host.p_account', { u: a.detail.account, n: a.detail.sources }) : a.detail.users.length ? t('host.p_users', { u: a.detail.users.slice(0, 6).join(', ') }) : (a.detail.ports.length ? t('host.p_ports', { p: a.detail.ports.slice(0, 12).map((y) => NOX.port(y, (a.detail.protos || {})[y])).join(', ') }) : '');
    const pages = (a.detail.paths || []).length ? `<div class="d mono" style="overflow-wrap:anywhere">${esc(t('host.p_paths', { p: a.detail.paths.map((x) => x.slice(0, 60)).join(', ') }))}</div>` : '';
    const why = a.detail.why ? `<div class="d" style="color:#fff">${esc(t('why.' + a.detail.why))}</div>` : '';
    const dis = a.detail.dismissed ? ' · ' + t('host.dismissed') : '';
    return `<div class="prob${a.active ? '' : ' off'}"><div class="t"><span><span style="color:${a.level === 1 ? '#ffb36b' : '#ff7a7e'}">${esc(t('level.' + a.level))}</span> · ${esc(t('rule.' + a.rule) + dis)}</span><span class="muted" style="font-weight:400;font-size:12px;white-space:nowrap">${esc(NOX.time(a.start))}–${esc(a.live ? t('host.now') : NOX.time(a.last))}</span></div>` +
      `<div class="d">${esc(role)} · ${esc(t(a.count === 1 ? 'graph.attempt_one' : 'graph.attempts', { n: NOX.num(a.count) }))}${extra ? ' · ' + esc(extra) : ''}` +
      `${a.detail.other_targets ? ' · ' + esc(t('host.p_more', { n: NOX.num(a.detail.other_targets) })) : ''}</div>${pages}${why}${(a.mitre || []).length ? `<div class="mitre"><span>MITRE ATT&amp;CK®</span>${a.mitre.map((m) => `<div><a href="${esc(m.url)}" target="_blank" rel="noopener noreferrer">${esc(m.id)} ↗</a> ${esc(m.name)} <span>· ${esc(m.tactic)}</span></div>`).join('')}</div>` : ''}</div>`;
  }).join('') : `<p class="muted" style="margin:0;font-size:13px">${esc(t('host.no_problems'))}</p>`;

  const all = p.findings || [], fs = all.filter((f) => f.type !== 'zabbix'), zs = all.filter((f) => f.type === 'zabbix');
  $('zbxCard').hidden = !zs.length;
  $('zbx').innerHTML = zs.map((f) => {
    const off = f.dismissed || f.ended;
    return `<div class="find${off ? ' off' : ''}"><div class="t"><b>${esc(t('zbx.sev' + (f.severity || 0)))}</b><span class="muted">${esc(NOX.dateTime(f.first))}</span></div><div class="d">${esc(f.text)}</div>` +
      `<div class="b">${off ? `<span class="muted">${esc(f.ended ? t('zbx.over', { t: NOX.dateTime(f.ended) }) : t('host.dismissed'))}</span>` : `<button class="btn small" data-fid="${f.id}">${esc(t('find.dismiss'))}</button>`}</div></div>`;
  }).join('');
  $('findCard').hidden = !fs.length;
  $('finds').innerHTML = fs.map((f) => {
    const off = f.dismissed || f.ended, st = f.dismissed ? t('host.dismissed') : f.ended ? t('find.over', { t: NOX.time(f.ended) }) : f.learning ? t('find.learning') : '';
    return `<div class="find${off ? ' off' : ''}"><div class="t"><b>${esc(t('find.' + f.type))}${f.severity && f.severity !== 'other' ? ' · ' + esc(f.severity) : ''}</b><span class="muted">${esc(NOX.dateTime(f.last))}${f.count > 1 ? ' · ' + NOX.num(f.count) + '×' : ''}</span></div>` +
      (f.sample && f.type.startsWith('new_template') ? '' : `<div class="d">${esc(f.text)}</div>`) + (f.sample ? `<div class="d mono">${esc(f.sample)}</div>` : '') +
      `<div class="b">${st ? `<span class="muted">${esc(st)}</span>` : ''}${off ? '' : `<button class="btn small" data-fid="${f.id}">${esc(t(f.type === 'regular' ? 'learn.make' : 'find.dismiss'))}</button>`}</div></div>`;
  }).join('');
  $('zbx').onclick = $('finds').onclick = async (ev) => { const b = ev.target.closest('[data-fid]'); if (!b) return; b.disabled = true; try { await NOX.post('/api/findings/' + b.dataset.fid + '/dismiss', {}); b.closest('.find').classList.add('off'); b.remove(); } catch (e) { b.disabled = false; } };

  $('events').innerHTML = p.events.length ? p.events.map((e) => `<div class="ev"><span class="mono muted" style="font-size:12px">${esc(NOX.time(e.ts))}</span>` +
    `<span class="dt" style="background:${EV_COLORS[e.kind] || '#8b9ab0'}"></span><span style="font-size:13px;line-height:1.4">${esc(e.kind === 'restart' ? t('host.ev_restart') : e.text)}</span></div>`).join('')
    : `<p class="muted" style="margin:0;font-size:13px">${esc(t('host.no_events'))}</p>`;
  if (p.tenant) tenantPage(p, span);
}

// A Microsoft 365 tenant: aunox sees who signs in and from where, not its traffic.
const OUTCOME = ['#2fbf71', '#ff5a5f', '#ffb347'];        // successful, failed, unfinished
function tenantPage(p, span) {
  const x = p.tenant, esc = NOX.esc, t = NOX.t, num = NOX.num, sum = (n) => n[0] + n[1] + n[2];
  const kp = [
    { l: t('ten.k_signins', { w: span }), v: num(sum(x.n)), n: t('ten.k_signins_n', { s: num(x.n[0]), i: num(x.n[2]) }) },
    { l: t('ten.k_failed', { w: span }), v: num(x.n[1]), n: '', warn: x.n[1] > 0 && p.problems.some((a) => a.active && !a.detail.dismissed) },
    { l: t('ten.k_users'), v: num(x.users_n), n: t('ten.k_users_n') },
    { l: t('ten.k_places'), v: num(x.places_n), n: x.unknown_n ? t('ten.k_places_n', { n: num(x.unknown_n) }) : '' },
    { l: t('ten.k_last'), v: x.last ? NOX.ago(p.now - x.last) : '–', n: t(x.silent ? 'ten.k_last_silent' : 'ten.k_last_n'), warn: x.silent },
    { l: t('host.k_alarms'), v: num(p.kpis.alarms), n: t('host.k_alarms_n', { n: p.kpis.alarm_sources }), warn: p.kpis.alarms > 0 }
  ];
  $('kpis').innerHTML = kp.map((k) => `<div class="kpi${k.warn ? ' warn' : ''}"><div class="l">${esc(k.l)}</div><div class="v">${esc(k.v)}</div><div class="n">${esc(k.n)}</div></div>`).join('');

  $('chartTitle').textContent = t('ten.chart', { w: span, s: x.step_s / 60 });
  $('chartLegend').innerHTML = ['ten.ok', 'ten.fail', 'ten.open'].map((k, i) => `<span class="row" style="gap:6px"><i style="width:12px;height:10px;border-radius:2px;background:${OUTCOME[i]};display:inline-block"></i>${esc(t(k))}</span>`).join('');
  tenantChart(p, x);

  const cells = (n) => n.map((v, i) => `<td class="r mono"${v ? ` style="color:${OUTCOME[i]}"` : ' style="color:#5d6b80"'}>${num(v)}</td>`).join('');
  const heads = ['ten.ok', 'ten.fail', 'ten.open'].map((k) => `<th class="r">${esc(t(k))}</th>`).join('');
  $('peersTitle').textContent = t('ten.places');
  $('peers').innerHTML = `<thead><tr><th>${esc(t('ten.c_place'))}</th><th>${esc(t('ten.c_kind'))}</th><th>${esc(t('ten.k_users'))}</th>${heads}<th>${esc(t('ten.c_last'))}</th></tr></thead><tbody>` +
    (x.places.length ? x.places.map((r) => `<tr><td><a href="/host/${esc(r.ip)}" style="color:#eef3f8;font-weight:600;text-decoration:none">${esc(r.name)}</a>${r.name === r.ip ? '' : `<div class="mono muted" style="font-size:11px">${esc(r.ip)}</div>`}</td>` +
      `<td${r.kind === 'unknown' || r.kind === 'blocked' ? ' style="color:#ffb347"' : ' class="muted"'}>${esc(t('ten.kind_' + r.kind))}</td><td class="muted" style="font-size:13px;overflow-wrap:anywhere">${esc(r.who.join(', '))}${r.users > r.who.length ? esc(t('ten.more', { n: num(r.users - r.who.length) })) : ''}</td>` +
      `${cells(r.n)}<td class="muted" style="font-size:12px">${esc(NOX.ago(p.now - r.last))}</td></tr>`).join('') : `<tr><td colspan="7" class="muted">${esc(t('ten.none'))}</td></tr>`) + '</tbody>';
  $('portsTitle').textContent = t('ten.k_users');
  $('ports').innerHTML = `<div style="overflow-x:auto"><table><thead><tr><th>${esc(t('ten.c_user'))}</th><th class="r">${esc(t('ten.k_places'))}</th>${heads}<th>${esc(t('ten.c_last'))}</th></tr></thead><tbody>` +
    (x.users.length ? x.users.map((r) => `<tr><td style="overflow-wrap:anywhere">${esc(r.user)}</td><td class="r mono">${num(r.places)}</td>${cells(r.n)}<td class="muted" style="font-size:12px">${esc(NOX.ago(p.now - r.last))}</td></tr>`).join('')
      : `<tr><td colspan="6" class="muted">${esc(t('ten.none'))}</td></tr>`) + '</tbody></table></div>';
}

function tenantChart(p, x) {
  const X0 = 50, X1 = 990, Y0 = 14, Y1 = 190, S = x.series, w = (X1 - X0) / S.length;
  const top = Math.max(4, ...S.map((s) => s.n[0] + s.n[1] + s.n[2])), max = Math.ceil(top / 4) * 4;
  const Y = (v) => Y1 - v / max * (Y1 - Y0), X = (ts) => X0 + (ts - S[0].ts) / x.step_s * w;
  let out = '';
  for (let i = 0; i <= 4; i++) out += `<line x1="${X0}" x2="${X1}" y1="${Y(max * i / 4)}" y2="${Y(max * i / 4)}" stroke="#1a2433"/><text x="${X0 - 6}" y="${Y(max * i / 4) + 4}" text-anchor="end" font-size="11" fill="#8b9ab0" font-family="JetBrains Mono, monospace">${NOX.num(max * i / 4)}</text>`;
  p.attack_spans.forEach((a) => {
    const x0 = Math.max(X0, X(a.start)), x1 = Math.min(X1, Math.max(x0 + 3, X(a.end)));
    if (x1 > X0) out += `<rect x="${x0.toFixed(1)}" y="${Y0}" width="${(x1 - x0).toFixed(1)}" height="${Y1 - Y0}" fill="#ff5a5f" fill-opacity="0.12"><title>${NOX.esc(a.title)}</title></rect>`;
  });
  S.forEach((s, i) => {
    let y = Y1;
    s.n.forEach((v, k) => { if (!v) return; const h = Y1 - Y(v); y -= h; out += `<rect x="${(X0 + i * w + w * 0.15).toFixed(1)}" y="${y.toFixed(1)}" width="${(w * 0.7).toFixed(1)}" height="${h.toFixed(1)}" fill="${OUTCOME[k]}"><title>${NOX.esc(NOX.time(s.ts) + ' · ' + NOX.t(['ten.ok', 'ten.fail', 'ten.open'][k]) + ': ' + v)}</title></rect>`; });
  });
  const each = Math.ceil(S.length / 7);
  S.forEach((s, i) => { if (i % each === 0) out += `<text x="${(X0 + i * w).toFixed(1)}" y="212" font-size="11" fill="#8b9ab0" font-family="JetBrains Mono, monospace">${NOX.time(s.ts)}</text>`; });
  if (!(x.n[0] + x.n[1] + x.n[2])) out += `<text x="520" y="110" text-anchor="middle" font-size="13" fill="#8b9ab0">${NOX.esc(NOX.t('ten.none'))}</text>`;
  $('chart').setAttribute('aria-label', $('chartTitle').textContent);
  $('chart').innerHTML = out;
}

function chart(p) {
  const S = p.series, n = S.length, X0 = 50, X1 = 990, Y0 = 14, Y1 = 190;
  const maxC = Math.max(10, ...S.map((s) => s.conns || 0)) * 1.1;
  const maxB = Math.max(1000, ...S.map((s) => Math.max(s.bps || 0, s.peak || 0))) * 1.1;
  const t0 = S.length ? S[0].ts : p.now - p.window_min * 60, t1 = p.now;
  const X = (ts) => X0 + (ts - t0) / Math.max(1, t1 - t0) * (X1 - X0);
  const YC = (v) => Y1 - v / maxC * (Y1 - Y0), YB = (v) => Y1 - v / maxB * (Y1 - Y0);
  let out = '';
  for (let i = 0; i <= 4; i++) {
    const v = maxC / 1.1 * i / 4, y = YC(v);
    out += `<line x1="${X0}" x2="${X1}" y1="${y.toFixed(1)}" y2="${y.toFixed(1)}" stroke="#1a2433"/><text x="${X0 - 6}" y="${(y + 4).toFixed(1)}" text-anchor="end" font-size="11" fill="#8b9ab0" font-family="JetBrains Mono, monospace">${NOX.num(v)}</text>`;
    if (i) out += `<text x="${X1 - 4}" y="${(YB(maxB / 1.1 * i / 4) - 4).toFixed(1)}" text-anchor="end" font-size="10" fill="#2dd4bf" opacity=".8" font-family="JetBrains Mono, monospace">${NOX.bps(maxB / 1.1 * i / 4)}</text>`;
  }
  // runs of known values; missing slots stay empty (aunox was down or no traffic data)
  const runs = []; let cur = [];
  S.forEach((s) => { if (s.conns == null) { if (cur.length) runs.push(cur); cur = []; } else cur.push(s); });
  if (cur.length) runs.push(cur);
  const half = (p.step_s / 2);
  runs.forEach((r) => {
    const area = `M${X(r[0].ts + half).toFixed(1)} ${Y1} ` + r.map((s) => `L${X(s.ts + half).toFixed(1)} ${YB(s.bps).toFixed(1)}`).join(' ') + ` L${X(r[r.length - 1].ts + half).toFixed(1)} ${Y1} Z`;
    out += `<path d="${area}" fill="#2dd4bf" fill-opacity="0.18"/>`;
    if (p.step_s > 60) out += `<path d="${r.map((s, i) => (i ? 'L' : 'M') + X(s.ts + half).toFixed(1) + ' ' + YB(s.peak || s.bps).toFixed(1)).join(' ')}" fill="none" stroke="#2dd4bf" stroke-width="1.2" stroke-dasharray="2 3" opacity=".8"/>`;
    out += `<path d="${r.map((s, i) => (i ? 'L' : 'M') + X(s.ts + half).toFixed(1) + ' ' + YC(s.conns).toFixed(1)).join(' ')}" fill="none" stroke="#5aa9ff" stroke-width="1.8"/>`;
    if (r.length === 1) out += `<circle cx="${X(r[0].ts + half).toFixed(1)}" cy="${YC(r[0].conns).toFixed(1)}" r="3" fill="#5aa9ff"/>`;
  });
  p.attack_spans.forEach((a) => {
    const x = X(Math.max(t0, a.start)), w = Math.max(3, X(Math.min(t1, a.end)) - x);
    out += `<rect x="${x.toFixed(1)}" y="${Y0}" width="${w.toFixed(1)}" height="${Y1 - Y0}" fill="#ff5a5f" fill-opacity="0.16" stroke="#ff5a5f" stroke-opacity="0.6"><title>${NOX.esc(a.title)}</title></rect>`;
  });
  let lastLabel = -1e9;
  p.restarts.forEach((ts) => {
    if (ts < t0) return;
    const x = X(ts);
    out += `<line x1="${x.toFixed(1)}" x2="${x.toFixed(1)}" y1="${Y0}" y2="${Y1}" stroke="#ffd84a" stroke-dasharray="3 3"/>`;
    if (x - lastLabel > 60 && x < X1 - 50) { out += `<text x="${(x + 4).toFixed(1)}" y="${Y0 + 10}" font-size="10" fill="#ffd84a">${NOX.esc(NOX.t('host.restart'))}</text>`; lastLabel = x; }
  });
  const ticks = 6;
  for (let i = 0; i <= ticks; i++) {
    const ts = t0 + (t1 - t0) * i / ticks;
    out += `<text x="${X(ts).toFixed(1)}" y="212" text-anchor="${i === 0 ? 'start' : i === ticks ? 'end' : 'middle'}" font-size="11" fill="#8b9ab0" font-family="JetBrains Mono, monospace">${NOX.time(ts)}</text>`;
  }
  if (!runs.length) out += `<text x="520" y="110" text-anchor="middle" font-size="13" fill="#8b9ab0">${NOX.esc(NOX.t('host.no_series'))}</text>`;
  $('chart').setAttribute('aria-label', NOX.t('host.chart', { w: '', s: Math.round(p.step_s / 60) }));
  $('chart').innerHTML = out;
}

// What aunox learned about this host; a button turns each piece into its opposite.
async function loadLearned() {
  const esc = NOX.esc, t = NOX.t;
  let d;
  try { d = await NOX.api('/api/learned/' + encodeURIComponent(H.ip) + '?q=' + encodeURIComponent($('learnQ').value)); } catch (e) { $('learnMore').textContent = e.message; return; }
  const state = (x) => (x.marked === 2 ? 'learn.no' : x.marked === 1 ? 'learn.hand' : x.new ? (x.admin ? 'learn.admin' : 'learn.new') : 'learn.ok');
  H.learned = d.rows;
  $('learnRows').innerHTML = `<thead><tr><th>${esc(t('host.c_host'))}</th><th>${esc(t('graph.ports'))}</th><th>${esc(t('learn.first'))}</th><th>${esc(t('host.c_last'))}</th><th>${esc(t('learn.state'))}</th><th></th></tr></thead><tbody>` +
    (d.rows.length ? d.rows.map((x, i) => `<tr><td>${x.out ? '→' : '←'} ${x.other === 'internet' ? esc(x.name) : `<a href="/host/${esc(x.other)}" style="color:#eef3f8;text-decoration:none">${esc(x.name)}</a>${x.name === x.other ? '' : ` <span class="mono muted" style="font-size:11px">${esc(NOX.addr(x.other))}</span>`}`}</td>` +
      `<td class="mono" style="font-size:12px">${esc(NOX.port(x.port))}</td><td class="muted" style="font-size:12px">${esc(NOX.dateTime(x.first))}</td><td class="muted" style="font-size:12px">${esc(NOX.ago(d.now - x.last))}</td>` +
      `<td style="font-size:12px;color:${x.new ? '#fff' : '#8b9ab0'}">${x.new ? '● ' : ''}${esc(t(state(x)))}</td><td class="r"><button class="btn small" data-learn="${i}">${esc(t(x.new ? 'learn.make' : 'learn.take'))}</button></td></tr>`).join('')
      : `<tr><td colspan="6" class="muted">${esc(t('learn.none'))}</td></tr>`) + '</tbody>';
  H.regular = d.regular || [];
  $('regCard').hidden = !H.regular.length;
  $('regRows').innerHTML = `<thead><tr><th>${esc(t('host.c_host'))}</th><th>${esc(t('graph.ports'))}</th><th>${esc(t('reg.every'))}</th><th>${esc(t('reg.size'))}</th><th>${esc(t('host.c_last'))}</th><th>${esc(t('learn.state'))}</th><th></th></tr></thead><tbody>` +
    H.regular.map((x, i) => { const out = x.src === H.ip, other = out ? x.dst : x.src, name = out ? x.name : x.src;
      return `<tr><td>${out ? '→' : '←'} <a href="/host/${esc(other)}" style="color:#eef3f8;text-decoration:none;overflow-wrap:anywhere">${esc(name)}</a>${name === other ? '' : ` <span class="mono muted" style="font-size:11px">${esc(other)}</span>`}</td>` +
        `<td class="mono" style="font-size:12px">${esc(NOX.port(x.port, [x.proto]))}</td><td style="font-size:12px">${esc(t('reg.min', { n: Math.round(x.every / 60) }))}</td><td class="muted" style="font-size:12px">${NOX.num(Math.max(1, x.size / 1000))} KB</td><td class="muted" style="font-size:12px">${esc(NOX.ago(d.now - x.last))}</td>` +
        `<td style="font-size:12px;color:${x.normal ? '#8b9ab0' : '#fff'}">${x.normal ? '' : '● '}${esc(t(x.normal ? 'learn.ok' : 'learn.new'))}</td><td class="r"><button class="btn small" data-reg="${i}">${esc(t(x.normal ? 'learn.take' : 'learn.make'))}</button></td></tr>`; }).join('') + '</tbody>';
  $('learnMore').textContent = d.total > d.rows.length ? t('learn.more', { n: d.rows.length, a: NOX.num(d.total) }) : d.learning ? t('learn.still') : '';
}

async function load() {
  try {
    H.data = await NOX.api('/api/host/' + encodeURIComponent(H.ip) + '?window=' + H.win);
    render();
  } catch (e) { $('clock').textContent = e.message; }
}

(async function start() {
  await NOX.init();
  document.addEventListener('click', (ev) => {
    const b = ev.target.closest('[data-win]');
    if (b) { H.win = +b.dataset.win; load(); }
  });
  if (H.ip.includes(':') && H.ip.startsWith('m365')) $('learnCard').hidden = true;
  $('learn').ontoggle = () => { if ($('learn').open) loadLearned(); };
  if (location.hash === '#learn') $('learn').open = true;
  let typing = null;
  $('learnQ').oninput = () => { clearTimeout(typing); typing = setTimeout(loadLearned, 300); };
  $('learnRows').onclick = async (ev) => {
    const b = ev.target.closest('[data-learn]'); if (!b) return;
    const x = H.learned[+b.dataset.learn]; b.disabled = true;
    try { await NOX.post('/api/learned', { src: x.src, dst: x.dst, port: x.port, normal: x.new }); load(); } catch (e) { $('learnMore').textContent = e.message; }
    loadLearned();
  };
  $('regRows').onclick = async (ev) => {
    const b = ev.target.closest('[data-reg]'); if (!b) return;
    const x = H.regular[+b.dataset.reg]; b.disabled = true;
    try { await NOX.post('/api/learned', { src: x.src, dst: x.dst, port: x.port, normal: !x.normal, regular: true }); load(); } catch (e) { $('learnMore').textContent = e.message; }
    loadLearned();
  };
  await load();
  let soon = null;
  NOX.live((msg) => {
    if (msg.type === 'tick' && H.win > 60) return;            // coarse views do not need every tick
    if (msg.ip && msg.ip !== H.ip && msg.type !== 'alarm' && msg.type !== 'tick') return;
    clearTimeout(soon); soon = setTimeout(load, msg.type === 'tick' ? 100 : 400);
  }, load);
  setInterval(() => { if (!document.hidden) load(); }, 60000);
})();
