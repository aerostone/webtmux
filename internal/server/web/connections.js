(() => {
  const dialog = document.getElementById('connections-dialog');
  const el = id => document.getElementById(id);
  let timer = null;
  let pending = false;
  let queued = false;
  let generation = 0;
  const states = {connecting: '连接中', connected: '已连接', disconnected: '已断开', failed: '失败'};
  const operations = {terminal: '终端', sessions: '会话列表', options: '主机检查', create: '创建会话', kill: '删除会话'};
  const bytes = value => value < 1024 ? value + ' B' : value < 1024 * 1024 ? (value / 1024).toFixed(1) + ' KiB' : (value / 1024 / 1024).toFixed(1) + ' MiB';
  const duration = ms => ms < 60000 ? Math.floor(ms / 1000) + ' 秒' : Math.floor(ms / 60000) + ' 分 ' + Math.floor(ms / 1000 % 60) + ' 秒';

  function populateHosts() {
    const select = el('connections-host'), selected = select.value;
    select.replaceChildren(new Option('全部主机', ''));
    availableHosts.forEach(host => select.add(new Option(host.name + (host.type === 'ssh' ? ' · SSH' : ''), host.id)));
    if (availableHosts.some(host => host.id === selected)) select.value = selected;
  }

  function renderEvents(target, events, emptyText) {
    target.replaceChildren();
    if (!events.length) {
      const empty = document.createElement('p'); empty.className = 'connections-empty'; empty.textContent = emptyText;
      target.appendChild(empty); return;
    }
    events.forEach(event => {
      const card = document.createElement('article'); card.className = 'connection-event';
      const state = Object.hasOwn(states, event.status) ? event.status : 'failed';
      const stamp = new Date(event.timestamp).toLocaleString('zh-CN', {hour12: false});
      card.innerHTML = `${hostBadge(event.host_id, event.host_name, event.host_type)}
        <div class="connection-title"><span class="connection-state ${state}">${states[state]}</span> · ${esc(operations[event.operation] || '连接')}${event.session_id ? ' ' + esc(event.session_id) : ''}</div>
        <div class="connection-detail">${esc(event.message)}${event.code ? ' · ' + esc(event.code) : ''}${event.count > 1 ? ' · 累计 ' + event.count + ' 次' : ''}</div>
        <div class="connection-detail">${esc(stamp)} · ${duration(event.duration_ms)}${event.operation === 'terminal' ? ' · ↑ ' + bytes(event.input_bytes) + ' / ↓ ' + bytes(event.output_bytes) : ''}</div>`;
      target.appendChild(card);
    });
  }

  async function refresh() {
    if (!dialog.open || document.hidden || appView.style.display !== 'flex') return;
    if (pending) { queued = true; return; }
    pending = true;
    const current = generation, host = el('connections-host').value;
    el('connections-refresh').disabled = true;
    try {
      const data = await api('GET', '/api/connections' + (host ? '?host=' + encodeURIComponent(host) : ''));
      if (current !== generation || host !== el('connections-host').value || !dialog.open) return;
      renderEvents(el('connections-active'), data.active, '当前没有终端连接。');
      renderEvents(el('connections-events'), data.events, '暂无连接事件，连接会话后会在这里显示。');
      el('connections-summary').textContent = '在线 ' + data.active.length + ' · 最近事件 ' + data.events.length + ' · 更新于 ' + new Date(data.server_time).toLocaleTimeString('zh-CN', {hour12: false});
      el('connections-message').textContent = '';
    } catch (error) {
      if (current !== generation || !dialog.open) return;
      el('connections-message').textContent = '更新失败：' + error.message;
    } finally {
      pending = false; el('connections-refresh').disabled = false;
      if (queued) { queued = false; refresh(); }
    }
  }

  function startRefresh() {
    clearInterval(timer); timer = null;
    if (dialog.open && !document.hidden) { refresh(); timer = setInterval(refresh, 5000); }
  }
  el('connections-open').addEventListener('click', () => {
    closeHeaderMenu(); generation++; populateHosts();
    el('connections-message').textContent = '';
    dialog.showModal(); startRefresh();
  });
  el('connections-close').addEventListener('click', () => dialog.close());
  el('connections-refresh').addEventListener('click', refresh);
  el('connections-host').addEventListener('change', () => { generation++; refresh(); });
  dialog.addEventListener('close', () => { generation++; clearInterval(timer); timer = null; });
  document.addEventListener('visibilitychange', startRefresh);
  document.addEventListener('webtmux-hosts-loaded', populateHosts);
  document.addEventListener('webtmux-login-required', () => {
    generation++; dialog.close(); clearInterval(timer); timer = null;
    el('connections-active').replaceChildren(); el('connections-events').replaceChildren();
  });
})();
