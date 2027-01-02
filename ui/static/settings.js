'use strict';

const $ = (id) => document.getElementById(id);
let SET = null, HEALTH = null;

const val = (id) => $(id).value.trim();

/* The scheme: everything that follows from the addresses typed in it. */
function packLinks() {
  const t = NOX.t, au = val('packHost'), nf = val('nfHost'), lg = val('g2Host');
  $('dlFlows').href = '/api/contentpack/flows?host=' + encodeURIComponent(au) + '&port=' + SET.ports.flows;
  $('dlEvents').href = '/api/contentpack/events?host=' + encodeURIComponent(au) + '&port=' + SET.ports.events;
  $('flowsPort').textContent = 'UDP ' + SET.ports.flows; $('eventsPort').textContent = 'UDP ' + SET.ports.events;
  $('alarmsPort').textContent = ($('ogProto').value === 'udp' ? 'UDP ' : 'TCP ') + $('ogPort').value;
  $('ogHost').textContent = lg || '–';
  const real = lg === 'graylog' ? au : lg;                       // "graylog" is a name only inside Docker
  // beside Graylog, as its installer expects, it sends to 127.0.0.1: the input of its pack listens only there
  const page = (val('clUrl').match(/^(?:https?:\/\/)?(\[[^\]]+\]|[^:/]+)/) || [])[1] || '', beside = !page || page.replace(/[\[\]]/g, '') === real;
  $('clGelf').value = beside ? 'http://127.0.0.1:12202/gelf' : real ? `http://${real.includes(':') ? `[${real}]` : real}:12202/gelf` : '';
  $('clListen').hidden = beside;
  $('where').textContent = lg === 'graylog' ? t('set.where_own') : !nf || !lg ? t('set.where_none') : nf === lg ? t('set.where_one', { a: nf }) : t('set.where_two', { a: nf, b: lg });
}

/* What aunox can know about the packs: whether messages come. It never asks Graylog. */
function renderScheme() {
  const t = NOX.t, h = HEALTH, now = h.now, lg = val('g2Host');
  const show = (id, cls, text) => { $(id).className = cls; $(id).textContent = (cls === 'ok' ? '● ' : '○ ') + text; };
  const state = (id, f, ok) => (!f.last ? show(id, 'muted', t('set.waiting')) : now - f.last < 120 ? show(id, 'ok', t(ok)) : show(id, 'err', t('set.silent', { a: NOX.ago(now - f.last) })));
  state('nfState', h.feeds.flows, 'set.p1_ok');
  const from = h.feeds.events.senders.filter((s) => now - s.last < 600).map((s) => s.ip);
  if (/^[\d.]+$/.test(lg) && lg !== val('packHost') && from.length && !from.includes(lg)) show('g2State', 'muted', t('set.p2_other', { a: from.join(', ') }));
  else state('g2State', h.feeds.events, 'set.p2_ok');
}

function renderDetector() {
  const d = SET.detector, t = NOX.t, esc = NOX.esc, alive = d.last && d.now - d.last < 2 * 3600;   // it reports at least once an hour
  $('detOn').checked = d.enabled;
  $('detOn').onchange = async () => { try { await NOX.post('/api/settings/detector', { enabled: $('detOn').checked }); SET = await NOX.api('/api/settings'); } catch (e) { /* shown as it is on the server */ } renderDetector(); };
  if (!d.enabled) { $('detState').innerHTML = `<span class="muted">○ ${esc(t('set.det_off'))}</span>`; return; }
  $('detState').innerHTML = !d.last ? `<span class="muted">○ ${esc(t(d.beside ? 'set.det_wait' : 'set.det_none'))}</span>` :
    `<span class="${alive ? 'ok' : 'err'}">● ${esc(t(alive ? 'set.det_ok' : 'set.det_silent', { a: NOX.ago(d.now - d.last) }))}</span>` +
    (d.version ? ` · v${esc(d.version)}` : '') + (d.phase ? ' · ' + esc(t('set.phase_' + d.phase)) : '');
}
function renderOutputs() {
  const o = SET.outputs, t = NOX.t, g = o.graylog, w = o.webhook;
  $('ogOn').checked = g.enabled; $('ogPort').value = g.port; $('ogProto').value = g.protocol; $('ogLevel').value = g.min_level; $('ogMailTo').value = (g.mail_to || []).join(', ');
  $('owOn').checked = w.enabled; $('owUrl').value = w.url; $('owLevel').value = w.min_level;
  const http = () => { const on = $('ogProto').value === 'http'; $('ogHttp').hidden = !on; $('ogPlain').hidden = on; };
  http();
  $('ogProto').onchange = () => { http(); if ($('ogProto').value === 'http' && $('ogPort').value === '12201') $('ogPort').value = 12203; packLinks(); };
  const who = () => { const n = $('ogMailTo').value.split(/[\s,;]+/).filter(Boolean); $('mailWho').textContent = !n.length ? t('set.mail_none') : n.length === 1 ? n[0] : t('set.mail_n', { n: n.length }); };
  who(); $('ogMailTo').oninput = who;
  $('g2Host').value = g.host; packLinks();
  $('g2Host').oninput = () => { $('ogOn').checked = !!val('g2Host'); packLinks(); if (HEALTH) renderScheme(); };
  $('ogPort').oninput = packLinks;
  $('dlLogs').onclick = async (ev) => {
    ev.preventDefault();
    if (!val('g2Host')) { say(t('set.g2_need'), true); $('g2Host').focus(); return; }
    $('ogOn').checked = true;
    if ($('ogProto').value !== 'http') { $('ogProto').value = 'http'; $('ogPort').value = 12203; }
    try { await save(); await again(); say(t('set.g2_next')); location.href = '/api/contentpack/logs?host=' + encodeURIComponent(val('packHost')) + '&port=' + SET.ports.events; } catch (e) { say(e.message, true); }
  };
  $('newKey').onclick = async () => {
    if ($('newKey').dataset.sure !== '1') { $('newKey').dataset.sure = '1'; $('newKey').textContent = t('set.out_newkey_sure'); $('keyMsg').textContent = t('set.out_newkey_text'); return; }
    $('newKey').dataset.sure = ''; $('newKey').textContent = t('set.out_newkey');
    try { await NOX.post('/api/settings/outputs/graylog/key', {}); $('keyMsg').textContent = t('set.out_newkey_done'); } catch (e) { $('keyMsg').textContent = e.message; }
  };
  const st = (k) => { const s = SET.outputs_state[k] || {}; return !o[k].enabled ? '' : (s.waiting ? t('set.out_waiting', { n: s.waiting }) + ' · ' : '') + (s.dropped ? t('set.out_dropped', { n: s.dropped }) + ' · ' : '') + (s.error ? t('set.out_err', { e: s.error }) : s.last ? t('set.out_ok', { t: NOX.dateTime(s.last), n: s.sent }) : t('set.out_idle')); };
  $('ogState').textContent = st('graylog'); $('owState').textContent = st('webhook');
  const save = async () => {
    let cl = val('clUrl');
    if (cl && !/^https?:\/\//.test(cl)) cl = 'https://' + cl + (/:\d+$/.test(cl) ? '' : ':8443');       // its own default port
    $('clUrl').value = cl;
    await NOX.post('/api/settings/links', { aunox: val('packHost'), netflow: val('nfHost'), cloudlogs: cl });
    await NOX.post('/api/settings/outputs', { graylog: { enabled: $('ogOn').checked, host: val('g2Host'), port: $('ogPort').value, protocol: $('ogProto').value, min_level: $('ogLevel').value, mail_to: $('ogMailTo').value },
      webhook: { enabled: $('owOn').checked, url: $('owUrl').value, min_level: $('owLevel').value } });
  };
  const say = (msg, bad) => ['outMsg', 'g2Msg', 'schMsg', 'optMsg'].forEach((k) => { $(k).textContent = msg; $(k).classList.toggle('err', !!bad); $(k).classList.toggle('ok', !bad); });
  const again = async () => { SET = await NOX.api('/api/settings'); renderOutputs(); };
  $('clOpen').onclick = async () => {
    if (!val('clUrl')) { say(t('set.cl_need'), true); $('clUrl').focus(); return; }
    const w = window.open('', '_blank');                          // before the wait, or the browser blocks it
    try { await save(); await again(); say(t('set.saved')); if (w) { w.opener = null; w.location = SET.links.cloudlogs; } } catch (e) { if (w) w.close(); say(e.message, true); }
  };
  $('clCopy').onclick = () => { $('clGelf').select(); if (document.execCommand('copy')) say(t('set.copied')); };       // the clipboard API needs https
  $('saveLinks').onclick = $('saveOut').onclick = async () => { try { await save(); await again(); say(t('set.saved')); } catch (e) { say(e.message, true); } };
  document.querySelectorAll('[data-test]').forEach((b) => { b.onclick = async () => {
    say('…');
    try { await save(); await NOX.post('/api/settings/outputs/' + b.dataset.test + '/test', {}); await again(); say(t(b.dataset.test === 'graylog' && SET.outputs.graylog.protocol === 'udp' ? 'set.out_sent_udp' : 'set.out_sent')); }
    catch (e) { say(e.message, true); }
  }; });
}
function renderLinks() {
  const l = SET.links;
  let old = '';
  try { old = localStorage.getItem('aunox.packHost'); } catch (e) { /* optional */ }     // where 0.14.0 and older kept it
  $('packHost').value = l.aunox || old || location.hostname;
  $('nfHost').value = l.netflow || (SET.outputs.graylog.host === 'graylog' ? 'graylog' : '');
  $('clUrl').value = l.cloudlogs;
}
function renderFeeds() {
  const t = NOX.t, esc = NOX.esc, h = HEALTH, now = h.now;
  $('version').textContent = 'aunox ' + h.version + ' · ' + t('set.engine', { e: h.flow_engine });
  $('feeds').innerHTML = ['flows', 'events'].map((k) => {
    const f = h.feeds[k];
    const state = f.last ? (now - f.last < 120 ? `<span class="ok">● ${esc(t('set.receiving'))}</span>` : `<span class="err">● ${esc(t('set.silent', { a: NOX.ago(now - f.last) }))}</span>`)
      : `<span class="muted">○ ${esc(t('set.waiting'))}</span>`;
    return `<div class="card" style="background:#0b111a"><h3>${esc(t('set.feed_' + k))} · udp/${esc(SET.ports[k])}</h3><div style="font-size:13px;line-height:1.8">${state}<br>` +
      `${esc(t('set.per_min'))}: <b>${NOX.num(f.per_minute)}</b> · ${esc(t('set.total'))}: <b>${NOX.num(f.total)}</b> · ${esc(t('set.errors'))}: <b>${NOX.num(f.errors)}</b><br>` +
      (f.senders.length ? esc(t('set.from')) + ': ' + f.senders.map((s) => `<span class="mono">${esc(s.ip)}</span> (${NOX.num(s.count)})`).join(', ') : '') + '</div></div>';
  }).join('');
  const st = h.store;
  $('storage').innerHTML = esc(t('set.storage_line', { mb: (st.bytes_on_disk / 1e6).toFixed(1), a: NOX.num(st.arc_a), b: NOX.num(st.arc_b), c: NOX.num(st.arc_c), h: NOX.num(st.hosts), e: NOX.num(st.events) })) +
    '<br>' + esc(t('set.archives_line')) +
    (h.baseline ? '<br>' + esc(h.baseline.learning ? t('set.baseline_learning', { n: h.baseline.days_left, e: NOX.num(h.baseline.entries) }) : t('set.baseline_ready', { e: NOX.num(h.baseline.entries), u: NOX.num(h.baseline.new) })) : '') +
    (h.regular ? '<br>' + esc(t(h.regular.learning ? 'set.regular_learning' : 'set.regular_ready', { k: NOX.num(h.regular.known) })) : '') +
    (h.routers && h.routers.length ? '<br>' + esc(t('set.routers_line', { r: h.routers.map((r) => r.id).join(', ') })) : '') +
    (h.rdns ? '<br>' + esc(t('set.rdns_line', { c: NOX.num(h.rdns.cached), q: NOX.num(h.rdns.queued), l: NOX.num(h.rdns.lookups) })) : '');
  const seen = [...new Set(['flows', 'events'].flatMap((k) => h.feeds[k].senders.map((s) => s.ip)).filter((ip) => ip !== 'vector'))];
  $('useSeen').onclick = () => saveSenders(seen);
}

function renderSenders() {
  $('senders').innerHTML = SET.senders.length ? SET.senders.map((s) => `<span class="chip">${NOX.esc(s)}</span>`).join(' ') : `<p class="muted" style="margin:0 0 10px;font-size:13px">${NOX.esc(NOX.t('set.anyone'))}</p>`;
}

async function saveSenders(list) {
  const r = await NOX.post('/api/settings/senders', { senders: list });
  SET.senders = r.senders; renderSenders();
  $('sendersMsg').textContent = NOX.t('set.saved');
}

/* A new version: shown, asked for, and waited for. After it the program starts anew, so everyone signs in again. */
let upTimer = 0;
async function renderUpdate() {
  const t = NOX.t, u = await NOX.api('/api/update'), busy = u.state === 'asked' || u.state === 'running';
  $('upCheck').checked = u.check;
  $('upState').className = u.newer || busy ? '' : 'muted';
  $('upState').textContent = busy ? t('set.up_run') : u.newer ? t('set.up_new', { v: u.version, n: u.latest }) : !u.check ? t('set.up_off', { v: u.version })
    : u.error || !u.latest ? t('set.up_unknown', { v: u.version, e: u.error }) : t('set.up_same', { v: u.version });
  dot('system', u.newer && !busy ? t('set.up_new', { v: u.version, n: u.latest }) : '', false);
  $('upNotes').textContent = u.notes.replace(/^## /gm, '').replace(/[`*]/g, '');
  $('upNews').hidden = !u.notes;
  $('upDo').hidden = busy || !u.newer || !u.possible; $('upHand').hidden = u.possible;
  sure(false);
  const failed = !busy && u.newer && u.state === 'failed';
  $('upMsg').className = failed ? 'err' : ''; $('upMsg').textContent = failed ? t('set.up_failed', { e: u.message }) : '';
  clearTimeout(upTimer);
  if (busy) upTimer = setTimeout(() => waitUpdate(u.version), 4000);
}
function sure(on) {
  $('upGo').dataset.sure = on ? '1' : ''; $('upGo').textContent = NOX.t(on ? 'set.up_sure' : 'set.up_go'); $('upNo').hidden = !on;
  $('upMsg').className = ''; $('upMsg').textContent = on ? NOX.t('set.up_ask') : '';
}
async function waitUpdate(old) {
  try {
    const p = await (await fetch('/api/ping', { cache: 'no-store' })).json();
    if (p.version !== old) { location.reload(); return; }
    await renderUpdate();
  } catch (e) { upTimer = setTimeout(() => waitUpdate(old), 4000); }        // away while it starts
}

function renderWeb() {
  const box = $('webPaths'), lines = () => box.value.split('\n').map((x) => x.trim()).filter(Boolean), p = SET.web.proposals;
  box.value = SET.web.login_paths.join('\n');
  $('webSeen').hidden = !p.length;
  $('webChips').innerHTML = p.map((x, i) => `<button class="btn small mono" data-path="${i}" style="margin:0;width:auto;align-self:auto">+ ${NOX.esc(x.path)} · ${NOX.num(x.count)}</button>`).join('');
  $('webChips').onclick = (ev) => { const b = ev.target.closest('[data-path]'); if (!b) return; box.value = [...lines(), p[+b.dataset.path].path].join('\n'); b.remove(); };
  $('webSave').onclick = async () => {
    try { await NOX.post('/api/settings/web', { login_paths: lines() }); SET = await NOX.api('/api/settings'); renderWeb(); $('webMsg').className = 'ok'; $('webMsg').textContent = NOX.t('set.saved'); }
    catch (e) { $('webMsg').className = 'err'; $('webMsg').textContent = e.message; }
  };
}

async function load() {
  SET = await NOX.api('/api/settings');
  renderLinks();
  renderDetector();
  renderOutputs();
  renderWeb();
  renderSenders();
}

/* ---- tabs ---- */
const TABS = ['connections', 'optional', 'alarms', 'system'];
function showTab() {
  const h = location.hash.slice(1), box = h && document.getElementById(h), inside = box && box.closest('[data-tab]');
  const k = TABS.includes(h) ? h : inside ? inside.dataset.tab : TABS[0];            // also #zabbix, #m365 ...
  document.querySelectorAll('[data-tab]').forEach((x) => { x.hidden = x.dataset.tab !== k; });
  document.querySelectorAll('[data-go]').forEach((x) => { const on = x.dataset.go === k; x.classList.toggle('on', on); if (on) x.setAttribute('aria-current', 'page'); else x.removeAttribute('aria-current'); });
  ['outMsg', 'g2Msg', 'schMsg', 'optMsg'].forEach((x) => { $(x).textContent = ''; });       // was about the tab before
  if (inside) { if (box.tagName === 'DETAILS') box.open = true; box.scrollIntoView({ block: 'nearest' }); } else window.scrollTo(0, 0);
}
/* A dot on a tab: something there needs a look, whichever tab is open. */
function dot(tab, why, bad) {
  const i = document.querySelector(`[data-go="${tab}"] i`);
  i.hidden = !why; i.className = bad ? 'bad' : ''; i.parentNode.title = why || '';
  i.textContent = ''; if (why) { i.setAttribute('role', 'img'); i.setAttribute('aria-label', why); }
}
/* What is known about the optional parts: when each was last heard. Only cloudlogs2gelf and the detector report all the time. */
function renderOptional() {
  const t = NOX.t, h = HEALTH, heard = h.heard || {}, ago = (ts) => NOX.ago(h.now - ts), bad = [];
  const put = (id, cls, text) => { $(id + 'State').className = 'st ' + cls; $(id + 'State').textContent = text; if (cls === 'err') bad.push(t('set.' + (id === 'zabbix' ? 'zbx' : id)) + ': ' + text); };
  const steady = (id, last, most, started) => (!last ? put(id, '', t(started ? 'set.waiting' : 'set.unused')) : h.now - last < most ? put(id, 'ok', t('set.receiving')) : put(id, 'err', t('set.silent', { a: ago(last) })));
  steady('m365', heard.m365, 1800, !!SET.links.cloudlogs);
  const apps = [['mssql', 'SQL Server'], ['postgresql', 'PostgreSQL'], ['iis', 'IIS']].filter((a) => heard[a[0]]);
  put('apps', apps.length ? 'ok' : '', apps.length ? apps.map((a) => a[1]).join(', ') + ' · ' + t('set.last_login', { a: ago(Math.max(...apps.map((a) => heard[a[0]]))) }) : t('set.unused'));
  put('zabbix', heard.zabbix ? 'ok' : '', heard.zabbix ? t('set.last_problem', { a: ago(heard.zabbix) }) : t('set.unused'));
  const d = SET.detector;
  if (!d.enabled) put('detector', '', t('set.off')); else steady('detector', d.last, 7200, d.beside);
  dot('optional', bad.join('\n'), true);
  const still = ['flows', 'events'].filter((k) => h.feeds[k].last && h.now - h.feeds[k].last > 600).map((k) => t('set.feed_' + k) + ': ' + t('set.silent', { a: ago(h.feeds[k].last) }));
  dot('connections', still.join('\n'), true);
  const out = ['graylog', 'webhook'].filter((k) => SET.outputs[k].enabled && (SET.outputs_state[k] || {}).error).map((k) => t('set.out_err', { e: SET.outputs_state[k].error }));
  dot('alarms', out.join('\n'), true);
}

async function health() {
  try { HEALTH = await NOX.api('/api/health'); renderFeeds(); renderScheme(); renderOptional(); } catch (e) { /* next round */ }
}

(async function start() {
  await NOX.init();
  showTab(); window.addEventListener('hashchange', showTab);
  if (new URLSearchParams(location.search).get('welcome')) $('welcome').hidden = false;
  await load(); await health();
  setInterval(() => { if (!document.hidden) health(); }, 5000);
  $('packHost').oninput = $('nfHost').oninput = $('clUrl').oninput = packLinks;
  const upFailed = (e) => { $('upState').className = 'err'; $('upState').textContent = e.message; };
  renderUpdate().catch(upFailed);
  $('dlZbx').onclick = async () => {         // an error as text, not as a page
    const r = await fetch('/api/zabbix-media-type');
    if (r.ok) { location.href = '/api/zabbix-media-type'; $('zbxMsg').textContent = ''; } else $('zbxMsg').textContent = (await r.json()).detail;
  };
  $('upCheck').onchange = async () => { try { await NOX.post('/api/settings/updates', { check: $('upCheck').checked }); await renderUpdate(); } catch (e) { upFailed(e); } };
  $('upNo').onclick = () => sure(false);
  $('upGo').onclick = async () => {
    if (!$('upGo').dataset.sure) { sure(true); return; }
    try { await NOX.post('/api/update', {}); await renderUpdate(); } catch (e) { sure(false); $('upMsg').className = 'err'; $('upMsg').textContent = e.message; }
  };
  $('clearSenders').onclick = () => saveSenders([]);
  $('pwForm').onsubmit = async (ev) => {
    ev.preventDefault();
    const tell = (text, bad) => { $('pwMsg').className = bad ? 'err' : 'ok'; $('pwMsg').textContent = text; };
    if ($('pwNew').value !== $('pwNew2').value) { tell(NOX.t('setup.mismatch'), true); return; }
    try { await NOX.post('/api/password', { current: $('pwNow').value, password: $('pwNew').value }); $('pwForm').reset(); tell(NOX.t('set.pw_done')); }
    catch (e) { tell(e.message, true); }
  };
  $('logout').onclick = async () => { await NOX.post('/api/logout'); location.href = '/login'; };
})();
