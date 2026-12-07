// Vault state contains metadata only. Passwords are never placed in browser storage.
(() => {
  const dialog = document.getElementById('vault-dialog');
  const el = id => document.getElementById(id);
  let state = null;
  let busy = false;
  let authGeneration = 0;

  function clearPasswords() {
    dialog.querySelectorAll('input[type="password"]').forEach(input => { input.value = ''; });
  }

  function render(next) {
    state = next;
    el('vault-open').style.display = next.enabled ? '' : 'none';
    if (!next.enabled) return;
    el('vault-open').textContent = 'Vault · ' + (next.locked ? '已锁定' : '已解锁');
    el('vault-state').textContent = !next.initialized ? '尚未创建凭据库，请设置独立的主密码。' : next.locked ? '凭据库已锁定，远端 SSH 暂不可用。' : '凭据库已解锁，远端 SSH 可用。';
    el('vault-unlock-form').hidden = !next.locked;
    el('vault-confirm-wrap').hidden = next.initialized;
    el('vault-confirm').required = !next.initialized;
    el('vault-unlock').textContent = next.initialized ? '解锁' : '创建 Vault';
    el('vault-manage').hidden = next.locked;
    el('vault-backup').hidden = !next.initialized;
    const select = el('vault-credential');
    const selected = select.value;
    select.replaceChildren();
    for (const credential of next.credentials) {
      const option = document.createElement('option');
      option.value = credential.id;
      option.textContent = credential.id + (credential.configured ? ' · 已保存口令' : ' · 未保存口令');
      select.appendChild(option);
    }
    if (next.credentials.some(c => c.id === selected)) select.value = selected;
    el('vault-credential-form').querySelectorAll('button,input,select').forEach(input => { input.disabled = !next.credentials.length; });
  }

  async function refresh() {
    const generation = authGeneration;
    const next = await api('GET', '/api/vault');
    if (generation === authGeneration) render(next);
  }

  async function action(operation, body, message) {
    if (busy) return;
    busy = true;
    const generation = authGeneration;
    const controls = [...dialog.querySelectorAll('button')].filter(button => button.id !== 'vault-close');
    controls.forEach(button => { button.disabled = true; });
    el('vault-message').textContent = '正在处理，请稍候…';
    el('vault-message').style.color = '#8b949e';
    clearPasswords();
    try {
      const next = await api('POST', '/api/vault/' + operation, body);
      if (generation !== authGeneration) return;
      render(next);
      el('vault-message').textContent = message;
      el('vault-message').style.color = '#3fb950';
      tmuxOptionsFetched.clear();
      loadSessionsList();
    } catch (error) {
      if (generation !== authGeneration) return;
      el('vault-message').textContent = error.message;
      el('vault-message').style.color = '#f85149';
    } finally {
      // Drop request references as soon as fetch has completed.
      if (body) Object.keys(body).forEach(key => { body[key] = ''; });
      busy = false;
      clearPasswords();
      controls.forEach(button => { button.disabled = false; });
      if (state) render(state);
    }
  }

  el('vault-open').addEventListener('click', async () => {
    closeHeaderMenu();
    clearPasswords();
    el('vault-message').textContent = '';
    dialog.showModal();
    try { await refresh(); if (state?.locked) el('vault-master').focus(); }
    catch (error) { el('vault-message').textContent = error.message; }
  });
  el('vault-close').addEventListener('click', () => dialog.close());
  dialog.addEventListener('close', clearPasswords);
  dialog.addEventListener('cancel', clearPasswords);

  el('vault-unlock-form').addEventListener('submit', event => {
    event.preventDefault();
    if (!state) return;
    const master = el('vault-master').value;
    if (!state.initialized && (master !== el('vault-confirm').value || [...master].length < 12)) {
      el('vault-message').textContent = '两次主密码须一致，且至少 12 个字符。'; return;
    }
    action(state.initialized ? 'unlock' : 'initialize', { master_password: master }, 'Vault 已解锁，可以连接远端主机。');
  });
  el('vault-lock').addEventListener('click', () => action('lock', {}, 'Vault 已锁定，远端连接已撤销。'));
  el('vault-credential-form').addEventListener('submit', event => {
    event.preventDefault();
    action('credential', { credential_id: el('vault-credential').value, passphrase: el('vault-passphrase').value }, 'SSH 口令已加密保存，请重新连接远端。');
  });
  el('vault-remove').addEventListener('click', () => {
    if (confirm('移除 ' + el('vault-credential').value + ' 的口令并断开当前远端连接？')) {
      action('credential', { credential_id: el('vault-credential').value, remove: true }, '口令已移除。');
    }
  });
  el('vault-password-form').addEventListener('submit', event => {
    event.preventDefault();
    const next = el('vault-new').value;
    if (next !== el('vault-new-confirm').value || [...next].length < 12) {
      el('vault-message').textContent = '两次新主密码须一致，且至少 12 个字符。'; return;
    }
    action('password', { current_password: el('vault-current').value, new_password: next }, '主密码已修改，请重新下载加密备份。');
  });
  el('vault-backup').addEventListener('click', async () => {
    try {
      const response = await appFetch('/api/vault/backup');
      if (!response.ok) { if (response.status === 401) showLogin(); throw new Error('下载备份失败，请检查登录与 Vault 状态。'); }
      const url = URL.createObjectURL(await response.blob());
      const link = document.createElement('a');
      link.href = url; link.download = 'webtmux-vault.age'; link.click();
      setTimeout(() => URL.revokeObjectURL(url), 1000);
    } catch (error) { el('vault-message').textContent = error.message; }
  });
  document.addEventListener('webtmux-authenticated', () => { refresh().catch(() => {}); });
  document.addEventListener('webtmux-login-required', () => {
    authGeneration++;
    dialog.close(); clearPasswords(); state = null;
    el('vault-open').style.display = 'none';
  });
  // The initial session check may complete before this script has loaded.
  if (appView.style.display === 'flex') refresh().catch(() => {});
})();
