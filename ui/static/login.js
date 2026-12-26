'use strict';
(async function () {
  await NOX.loadLang('en');
  try { await NOX.loadLang(localStorage.getItem('aunox.lang') || 'en'); } catch (e) { /* default */ }
  NOX.applyStatic(document);
  document.getElementById('f').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const err = document.getElementById('err');
    err.textContent = '';
    const r = await fetch('/api/login', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ password: document.getElementById('pw').value }) });
    if (r.ok) location.href = '/';
    else err.textContent = NOX.t('login.wrong');
  });
})();
