// Objects: what the user told aunox about the network. One tab per list, one search over all of them.
'use strict';

const $ = (id) => document.getElementById(id);
let SET = null, TAB = 'networks';

const siteFrom = (name) => ((name || '').includes(' - ') ? name.split(' - ')[0].trim() : '');    // "Company - office" -> Company
function netRow(n, withShow = true) {
  const d = document.createElement('div');
  d.className = 'obj netrow' + (withShow ? ' withshow' : '');
  d.innerHTML = `<input type="text" class="cidr mono" placeholder="10.0.1.0/24" value="${NOX.esc(n.cidr || '')}">` +
    `<input type="text" class="nm" placeholder="${NOX.esc(NOX.t('set.name_ph'))}" value="${NOX.esc(n.name || '')}">` +
    (withShow ? `<input type="text" class="site" placeholder="${NOX.esc(NOX.t('set.site_ph'))}" title="${NOX.esc(NOX.t('set.site_hint'))}" value="${NOX.esc(n.site == null ? siteFrom(n.name) : n.site)}">` : '') +
    (withShow ? `<label class="show" title="${NOX.esc(NOX.t('set.show_hint'))}"><input type="checkbox" class="vis"${n.hidden ? '' : ' checked'}> ${NOX.esc(NOX.t('set.show'))}</label>` : '') +
    `<button class="btn small" title="${NOX.esc(NOX.t('set.remove'))}">×</button>`;
  d.querySelector('button').onclick = () => d.remove();
  const nm = d.querySelector('.nm'), st = d.querySelector('.site');
  if (st && n.site == null) { st.oninput = () => { nm.oninput = null; }; nm.oninput = () => { st.value = siteFrom(nm.value); }; }     // follows the name until you type one
  return d;
}
function svcRow(v) {
  const esc = NOX.esc, t = NOX.t, box = document.createElement('div');
  const d = netRow({ cidr: v.name, name: v.label }, false); d.classList.remove('obj');
  d.querySelector('.cidr').placeholder = 'cloud.example.com'; d.querySelector('.nm').placeholder = t('set.svc_label');
  const ports = document.createElement('input'); ports.type = 'text'; ports.className = 'ports mono'; ports.title = t('set.svc_ports'); ports.setAttribute('aria-label', t('set.svc_ports'));
  ports.value = (v.ports || [80, 443]).join(', '); d.insertBefore(ports, d.lastElementChild);
  d.style.gridTemplateColumns = 'minmax(220px, 2fr) 1fr 110px 40px'; d.style.marginBottom = '2px';
  d.querySelector('button').onclick = () => box.remove();
  const a = document.createElement('div'); a.className = 'muted'; a.style.cssText = 'font-size:12px;margin:0 0 10px';
  a.innerHTML = !v.name ? '' : (v.addresses || []).length ? v.addresses.map((ip) => `<label style="margin-right:14px;white-space:nowrap"><input type="checkbox" data-addr="${esc(ip)}"${(v.skip || []).includes(ip) ? '' : ' checked'} style="vertical-align:-2px"> <a class="mono" href="/host/${esc(ip)}" target="_blank" style="color:#a3c2f0">${esc(ip)}</a></label>`).join('') + esc(t('set.svc_who'))
    : esc(t(v.failed ? 'set.svc_none' : 'set.svc_wait'));
  box.className = 'svc obj'; box.append(d, a);
  return box;
}
function renderServices() {
  $('svcs').innerHTML = ''; SET.services.forEach((v) => $('svcs').appendChild(svcRow(v)));
  $('svcDns').value = SET.services_dns;
  $('addSvc').onclick = () => { const r = svcRow({ name: '', label: '' }); $('svcs').appendChild(r); r.querySelector('.cidr').focus(); };
  $('saveSvc').onclick = async () => {
    const services = [...document.querySelectorAll('#svcs .svc')].map((r) => ({ name: r.querySelector('.cidr').value, label: r.querySelector('.nm').value,
      ports: r.querySelector('.ports').value.split(/[\s,]+/).filter(Boolean), skip: [...r.querySelectorAll('[data-addr]:not(:checked)')].map((c) => c.dataset.addr) }));
    try {
      await NOX.post('/api/settings/services', { services, dns: $('svcDns').value });
      $('svcMsg').textContent = NOX.t('set.svc_looking');
      setTimeout(async () => { SET = await NOX.api('/api/settings'); renderServices(); show(); $('svcMsg').textContent = NOX.t('set.saved'); }, 3500);
    } catch (e) { $('svcMsg').textContent = e.message; }
  };
}
function nameRow(ip, name) {
  const d = netRow({ cidr: ip, name }, false);
  d.querySelector('.cidr').placeholder = '10.0.1.25';
  return d;
}

function renderNets() {
  $('nets').innerHTML = '';
  SET.networks.forEach((n) => $('nets').appendChild(netRow(n)));
  if (!SET.proposed_networks.length) return;
  const p = document.createElement('p'); p.className = 'muted'; p.style.cssText = 'margin:14px 0 8px;font-size:13px'; p.textContent = NOX.t('obj.proposed');
  $('nets').appendChild(p);
  SET.proposed_networks.forEach((n) => $('nets').appendChild(netRow({ cidr: n.cidr, name: '' })));
}
function renderNames() {
  $('names').innerHTML = '';
  Object.entries(SET.hosts).forEach(([ip, name]) => $('names').appendChild(nameRow(ip, name)));
}
function renderLogs() {
  const d = SET.detector, t = NOX.t, esc = NOX.esc;
  $('logSrc').innerHTML = d.sources.map((s) => `<div class="lsrow obj"><span><b>${esc(s.source)}</b><small class="muted">${esc(s.ip ? t('set.ls_' + s.how) + ' · ' + s.name : t('set.ls_none'))}</small></span>` +
    `<input type="text" class="mono" data-src="${esc(s.source)}" value="${esc(SET.log_sources[s.source.toLowerCase()] || '')}" placeholder="${esc(s.ip || t('set.ls_ph'))}" aria-label="${esc(s.source)}"></div>`).join('');
  $('logSrcBtns').hidden = !d.sources.length;
  $('saveLogSrc').onclick = async () => {
    const links = {}; document.querySelectorAll('[data-src]').forEach((i) => { if (i.value.trim()) links[i.dataset.src] = i.value.trim(); });
    try { await NOX.post('/api/settings/log-sources', { links }); SET = await NOX.api('/api/settings'); renderLogs(); $('logSrcMsg').textContent = t('set.saved'); } catch (e) { $('logSrcMsg').textContent = e.message; }
  };
  if (!d.sources.length) $('logSrc').innerHTML = `<p class="muted" style="margin:0;font-size:13px">${esc(t(d.enabled ? 'obj.logs_none' : 'set.det_off'))}</p>`;
}
function tenantMore(x) {
  const t = NOX.t, esc = NOX.esc, n = x.n, num = (k) => NOX.num(n[k] || 0);
  const row = (p, text, btn, ours) => `<div class="tplace"><span class="mono">${esc(p)}</span><span class="muted">${text}</span><button class="btn small" data-place="${esc(p)}" data-tid="${esc(x.id)}" data-ours="${ours}">${esc(btn)}</button></div>`;
  return `<div class="tmore">${x.since ? `<p class="muted">${esc(t('obj.tenant_counts', { d: new Date(x.since * 1000).toLocaleString(), s: num('success'), f: num('failure'), i: num('interrupted'), o: n.other ? t('obj.tenant_counts_other', { n: num('other') }) : '', b: num('backfill'), r: num('repeated') }))}</p>` : ''}` +
    (x.places.length || x.blocked.length ? `<details${OPEN.has(x.id) ? ' open' : ''} data-open="${esc(x.id)}"><summary>${esc(t('obj.tenant_places', { n: x.places.length }))}</summary><p class="muted">${esc(t('obj.tenant_places_text'))}</p>` +
      x.places.map((p) => row(p.place, (p.office ? `<b>${esc(t('obj.tenant_office'))}</b> · ` : '') + esc(t('obj.tenant_users', { n: p.users, w: p.who.join(', ') + (p.users > p.who.length ? ' …' : '') })), t('obj.tenant_not_ours'), '')).join('') +
      x.blocked.map((p) => row(p, esc(t('obj.tenant_blocked')), t('obj.tenant_undo'), '1')).join('') + '</details>' : '') + '</div>';
}
const OPEN = new Set();
function renderTenants() {
  const t = NOX.t, esc = NOX.esc;
  $('tenantList').innerHTML = SET.tenants.map((x) => `<div class="lsrow obj"><span><b>${esc(x.name)}</b><small class="muted mono">${esc(x.id)}</small></span>` +
    `<select data-tenant="${esc(x.id)}" aria-label="${esc(x.name)}"><option value="">${esc(x.link ? t('obj.tenant_auto0') : t(SET.sites.includes(x.site) ? 'obj.tenant_auto' : 'obj.tenant_own', { s: x.site }))}</option>` +
    [...new Set(SET.sites.concat(x.link || []))].map((s) => `<option value="${esc(s)}"${s === x.link ? ' selected' : ''}>${esc(s)}</option>`).join('') + `</select>${tenantMore(x)}</div>`).join('')
    || `<p class="muted" style="margin:0;font-size:13px">${esc(t('obj.tenants_none'))}</p>`;
  document.querySelectorAll('[data-open]').forEach((d) => { d.ontoggle = () => { if (d.open) OPEN.add(d.dataset.open); else OPEN.delete(d.dataset.open); }; });
  $('tenantList').onclick = async (ev) => {
    const b = ev.target.closest('[data-place]'); if (!b) return;
    try { await NOX.post('/api/settings/tenant-place', { tenant: b.dataset.tid, place: b.dataset.place, ours: !!b.dataset.ours }); SET = await NOX.api('/api/settings'); renderTenants(); show(); }
    catch (e) { $('tenantMsg').className = 'err'; $('tenantMsg').textContent = e.message; }
  };
  $('tenantList').onchange = async () => {
    const links = {}; document.querySelectorAll('[data-tenant]').forEach((i) => { links[i.dataset.tenant] = i.value; });
    try { await NOX.post('/api/settings/tenants', { links }); SET = await NOX.api('/api/settings'); renderTenants(); show(); $('tenantMsg').className = 'ok'; $('tenantMsg').textContent = t('set.saved'); }
    catch (e) { $('tenantMsg').className = 'err'; $('tenantMsg').textContent = e.message; }
  };
}
function renderRoles() {
  const esc = NOX.esc, t = NOX.t;
  const rows = Object.entries(SET.roles || {}).map(([ip, r]) => ({ ip, label: t('role.' + r), body: { role: '' } }))
    .concat((SET.ignore_hosts || []).map((ip) => ({ ip, label: t('set.ignored'), body: { ignore: false } })));
  $('roles').innerHTML = rows.length ? rows.map((x, i) => `<div class="row obj" style="margin-bottom:6px"><span class="chip">${esc(x.ip)}</span>` +
    `<span style="font-size:13px">${esc(x.label)}</span><span class="muted" style="font-size:12px">${esc((SET.hosts || {})[x.ip] || '')}</span>` +
    `<button class="btn small" data-undo="${i}">${esc(t('set.remove'))}</button></div>`).join('') : `<p class="muted" style="margin:0;font-size:13px">${esc(t('set.none'))}</p>`;
  $('roles').onclick = async (ev) => {
    const b = ev.target.closest('[data-undo]'); if (!b) return;
    const x = rows[+b.dataset.undo];
    await NOX.post('/api/hosts/' + encodeURIComponent(x.ip), x.body);
    await reload();
  };
}

function renderRouters() {
  const esc = NOX.esc, t = NOX.t, conf = SET.routers || {}, seen = SET.exporters || {};
  const ids = [...new Set(Object.keys(seen).concat(Object.keys(conf)))].sort((a, b) => (seen[b] || 0) - (seen[a] || 0));
  $('routerList').innerHTML = ids.length ? ids.map((id) => {
    const c = conf[id] || {}, kind = (SET.exporter_kind || {})[id] || c.kind || 'router';
    const NAME = { router: 'set.kind_router', hypervisor: 'set.kind_hv', host: 'set.kind_host' };
    const MAKE = { router: 'set.make_router', hypervisor: 'set.make_hv', host: 'set.make_host' };
    const what = [t(NAME[kind]) + (kind === 'host' && c.kind !== 'host' && !c.same_as ? ' ' + t('set.own_only') : ''), c.model ? c.model : '', c.site ? t('set.site_is', { s: c.site }) : '', c.same_as ? t('set.same_as', { r: c.same_as }) : '', seen[id] ? '' : t('set.not_seen')].filter(Boolean).join(' · ');
    return `<div class="row obj" style="margin-bottom:6px"><span class="chip">${esc(id)}</span><span style="font-size:13px">${esc(what)}</span>` +
      `<span class="muted" style="font-size:12px">${esc((SET.hosts || {})[id] || '')}</span>` +
      (c.same_as ? '' : Object.keys(MAKE).filter((k) => k !== kind).map((k) => `<button class="btn small" data-rid="${esc(id)}" data-kind="${k}">${esc(t(MAKE[k]))}</button>`).join('')) +
      (Object.keys(c).length ? `<button class="btn small" data-rid="${esc(id)}" data-clear="1">${esc(t('set.clear'))}</button>` : '') + '</div>';
  }).join('') : `<p class="muted" style="margin:0;font-size:13px">${esc(t('set.none'))}</p>`;
  const vms = Object.entries(SET.vms || {});
  if (vms.length) $('routerList').innerHTML += `<p class="muted" style="margin:14px 0 6px;font-size:13px">${esc(t('set.vms_manual'))}</p>` +
    vms.map(([ip, hv]) => `<div class="row obj" style="margin-bottom:6px"><span class="chip">${esc(ip)}</span><span style="font-size:13px">${esc(hv ? t('set.vm_on', { h: (SET.hosts || {})[hv] || hv }) : t('set.vm_none'))}</span>` +
      `<button class="btn small" data-vm="${esc(ip)}">${esc(t('set.vm_auto'))}</button></div>`).join('');
  $('routerList').onclick = async (ev) => {
    const v = ev.target.closest('[data-vm]');
    if (v) { await NOX.post('/api/hosts/' + encodeURIComponent(v.dataset.vm), { runs_on: null }); await reload(); return; }
    const b = ev.target.closest('[data-rid]'); if (!b) return;
    const body = b.dataset.clear ? { kind: '', model: '', same_as: '', site: null } : { kind: b.dataset.kind };
    await NOX.post('/api/routers/' + encodeURIComponent(b.dataset.rid), body);
    await reload();
  };
}

// ---- tabs and search -------------------------------------------------------
const words = (el) => (el.textContent + ' ' + [...el.querySelectorAll('input')].map((i) => i.value + ' ' + (el.matches('.lsrow') ? i.placeholder : '')).join(' ')).toLowerCase();
function show() {
  const q = $('ofind').value.trim().toLowerCase(), counts = { networks: SET.networks.length, names: Object.keys(SET.hosts).length, services: SET.services.length,
    logs: SET.detector.sources.length, tenants: SET.tenants.length, devices: 0, roles: 0 };
  // a complete address matches only itself, not 10.0.0.4 inside 10.0.0.40
  const whole = /^(\d{1,3}\.){3}\d{1,3}$/.test(q) && new RegExp('(^|[^\\d.])' + q.replace(/\./g, '\\.') + '(?![\\d]|\\.\\d)');
  const hit = (w) => (whole ? whole.test(w) : w.includes(q));
  let any = false;
  document.querySelectorAll('[data-tab]').forEach((sec) => {
    const k = sec.dataset.tab, rows = [...sec.querySelectorAll('.obj')];
    let hits = 0;
    rows.forEach((r) => { const ok = !q || hit(words(r)); r.hidden = !ok; if (ok) hits++; });   // hidden rows stay in the form, so Save keeps them
    if (k === 'devices' || k === 'roles') counts[k] = rows.length;
    sec.hidden = q ? !hits : k !== TAB;                    // searching: every list that has something
    sec.querySelector('.tabname').hidden = !q;
    any = any || hits > 0;
    const b = document.querySelector(`[data-go="${k}"]`);
    b.classList.toggle('on', !q && k === TAB); b.querySelector('b').textContent = q ? hits : counts[k];
  });
  $('ofindNone').hidden = !q || any;
}
function go(k) { if (document.querySelector(`[data-tab="${k}"]`)) TAB = k; show(); }

async function reload() { SET = await NOX.api('/api/settings'); renderRoles(); renderRouters(); show(); }   // leaves unsaved edits in the other lists alone
async function load() {
  SET = await NOX.api('/api/settings');
  renderNets(); renderNames(); renderServices(); renderLogs(); renderTenants(); renderRoles(); renderRouters(); show();
}

(async function start() {
  await NOX.init();
  if (location.hash) TAB = document.querySelector(`[data-tab="${CSS.escape(location.hash.slice(1))}"]`) ? location.hash.slice(1) : TAB;
  await load();
  $('tabs').onclick = (ev) => { const b = ev.target.closest('[data-go]'); if (!b) return; $('ofind').value = ''; history.replaceState(null, '', '#' + b.dataset.go); go(b.dataset.go); };
  window.addEventListener('hashchange', () => go(location.hash.slice(1)));
  $('ofind').oninput = show;
  $('addNet').onclick = () => $('nets').appendChild(netRow({}));
  $('addName').onclick = () => $('names').appendChild(nameRow('', ''));
  $('saveNets').onclick = async () => {
    const nets = [...$('nets').querySelectorAll('.netrow')].map((r) => ({ cidr: r.querySelector('.cidr').value.trim(), name: r.querySelector('.nm').value.trim(), site: r.querySelector('.site').value.trim(), hidden: !r.querySelector('.vis').checked }))
      .filter((n) => n.cidr && n.name);
    try { await NOX.post('/api/settings/networks', { networks: nets }); $('netsMsg').className = 'ok'; $('netsMsg').textContent = NOX.t('set.saved'); SET = await NOX.api('/api/settings'); renderNets(); show(); }
    catch (e) { $('netsMsg').className = 'err'; $('netsMsg').textContent = e.message; }
  };
  $('saveNames').onclick = async () => {
    const hosts = {};
    $('names').querySelectorAll('.netrow').forEach((r) => { const ip = r.querySelector('.cidr').value.trim(); if (ip) hosts[ip] = r.querySelector('.nm').value.trim(); });
    try { await NOX.post('/api/settings/hosts', { hosts }); $('namesMsg').className = 'ok'; $('namesMsg').textContent = NOX.t('set.saved'); SET = await NOX.api('/api/settings'); show(); }
    catch (e) { $('namesMsg').className = 'err'; $('namesMsg').textContent = e.message; }
  };
})();
