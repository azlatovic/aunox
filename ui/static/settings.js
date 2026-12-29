'use strict';

const $ = (id) => document.getElementById(id);
let SET = null, HEALTH = null;

function packLinks() {
  const host = $('packHost').value.trim();
  try { localStorage.setItem('aunox.packHost', host); } catch (e) { /* optional */ }
  $('dlFlows').href = '/api/contentpack/flows?host=' + encodeURIComponent(host) + '&port=' + SET.ports.flows;
  $('dlEvents').href = '/api/contentpack/events?host=' + encodeURIComponent(host) + '&port=' + SET.ports.events;
  $('flowsPort').textContent = host + ':' + SET.ports.flows + '/udp';
  $('eventsPort').textContent = host + ':' + SET.ports.events + '/udp';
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
  $('ogOn').checked = g.enabled; $('ogHost').value = g.host; $('ogPort').value = g.port; $('ogProto').value = g.protocol; $('ogLevel').value = g.min_level; $('ogMailTo').value = (g.mail_to || []).join(', ');
  $('owOn').checked = w.enabled; $('owUrl').value = w.url; $('owLevel').value = w.min_level;
  const http = () => { const on = $('ogProto').value === 'http'; $('ogHttp').hidden = !on; $('ogPlain').hidden = on; };
  http();
  $('ogProto').onchange = () => { http(); if ($('ogProto').value === 'http' && $('ogPort').value === '12201') $('ogPort').value = 12203; };
  // pack 2 and "Send alarms" below are about the same Graylog: one address, shown in both places
  const own = () => { $('g2Own').hidden = $('g2Host').value.trim() !== 'graylog'; };
  $('g2Host').value = g.host; own();
  $('g2Host').oninput = () => { $('ogHost').value = $('g2Host').value; $('ogOn').checked = !!$('g2Host').value.trim(); own(); };
  $('ogHost').oninput = () => { $('g2Host').value = $('ogHost').value; own(); };
  $('dlLogs').onclick = async (ev) => {
    ev.preventDefault();
    if (!$('g2Host').value.trim()) { say(t('set.g2_need'), true); $('g2Host').focus(); return; }
    $('ogOn').checked = true;
    if ($('ogProto').value !== 'http') { $('ogProto').value = 'http'; $('ogPort').value = 12203; }
    try { await save(); await again(); say(t('set.g2_next')); location.href = '/api/contentpack/logs?host=' + encodeURIComponent($('packHost').value.trim()) + '&port=' + SET.ports.events; } catch (e) { say(e.message, true); }
  };
  $('newKey').onclick = async () => {
    if ($('newKey').dataset.sure !== '1') { $('newKey').dataset.sure = '1'; $('newKey').textContent = t('set.out_newkey_sure'); $('keyMsg').textContent = t('set.out_newkey_text'); return; }
    $('newKey').dataset.sure = ''; $('newKey').textContent = t('set.out_newkey');
    try { await NOX.post('/api/settings/outputs/graylog/key', {}); $('keyMsg').textContent = t('set.out_newkey_done'); } catch (e) { $('keyMsg').textContent = e.message; }
  };
  const st = (k) => { const s = SET.outputs_state[k] || {}; return !o[k].enabled ? '' : (s.waiting ? t('set.out_waiting', { n: s.waiting }) + ' · ' : '') + (s.dropped ? t('set.out_dropped', { n: s.dropped }) + ' · ' : '') + (s.error ? t('set.out_err', { e: s.error }) : s.last ? t('set.out_ok', { t: NOX.dateTime(s.last), n: s.sent }) : t('set.out_idle')); };
  $('ogState').textContent = st('graylog'); $('owState').textContent = st('webhook');
  const save = async () => {
    await NOX.post('/api/settings/outputs', { graylog: { enabled: $('ogOn').checked, host: $('ogHost').value, port: $('ogPort').value, protocol: $('ogProto').value, min_level: $('ogLevel').value, mail_to: $('ogMailTo').value },
      webhook: { enabled: $('owOn').checked, url: $('owUrl').value, min_level: $('owLevel').value } });
  };
  const say = (msg, bad) => ['outMsg', 'g2Msg'].forEach((k) => { $(k).textContent = msg; $(k).className = bad ? 'err' : 'ok'; });
  const again = async () => { SET = await NOX.api('/api/settings'); renderOutputs(); };
  $('saveOut').onclick = async () => { try { await save(); await again(); say(t('set.saved')); } catch (e) { say(e.message, true); } };
  document.querySelectorAll('[data-test]').forEach((b) => { b.onclick = async () => {
    say('…');
    try { await save(); await NOX.post('/api/settings/outputs/' + b.dataset.test + '/test', {}); await again(); say(t(b.dataset.test === 'graylog' && SET.outputs.graylog.protocol === 'udp' ? 'set.out_sent_udp' : 'set.out_sent')); }
    catch (e) { say(e.message, true); }
  }; });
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

async function load() {
  SET = await NOX.api('/api/settings');
  let host = location.hostname;
  try { host = localStorage.getItem('aunox.packHost') || host; } catch (e) { /* optional */ }
  $('packHost').value = host; packLinks();
  renderDetector();
  renderOutputs();
  renderSenders();
}

async function health() {
  try { HEALTH = await NOX.api('/api/health'); renderFeeds(); } catch (e) { /* next round */ }
}

(async function start() {
  await NOX.init();
  if (new URLSearchParams(location.search).get('welcome')) $('welcome').hidden = false;
  await load(); await health();
  setInterval(() => { if (!document.hidden) health(); }, 5000);
  $('packHost').addEventListener('input', packLinks);
  $('clearSenders').onclick = () => saveSenders([]);
  $('logout').onclick = async () => { await NOX.post('/api/logout'); location.href = '/login'; };
})();
