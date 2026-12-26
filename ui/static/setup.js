'use strict';
(async function () {
  await NOX.loadLang('en');
  NOX.applyStatic(document);
  document.getElementById('f').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const err = document.getElementById('err'), pw = document.getElementById('pw').value;
    err.textContent = '';
    if (pw !== document.getElementById('pw2').value) { err.textContent = NOX.t('setup.mismatch'); return; }
    try {
      await NOX.post('/api/setup', { site: document.getElementById('site').value, password: pw });
      location.href = '/settings?welcome=1';
    } catch (e) { err.textContent = e.message; }
  });
})();
