const {test} = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const path = require('node:path');
const html = fs.readFileSync(path.join(__dirname, '../../internal/server/web/index.html'), 'utf8');
const section = (start, end) => html.slice(html.indexOf(start), html.indexOf(end, html.indexOf(start)));

// Run the shipped lifecycle code with a controlled network/clock, including
// delayed native close events and background timer races.
function browser() {
  let now = 100000, next = 0;
  const timers = new Map(), sockets = [], events = {}, elements = new Map();
  const calls = {clear: 0, write: [], api: 0, reload: 0};
  const el = id => {
    if (!elements.has(id)) elements.set(id, {style: {}, dataset: {}, classList: {add() {}, remove() {}}, setAttribute(key, value) {this[key] = value;}, addEventListener(type, cb) {this[type] = cb;}, querySelector() {return el('overlay-button');}, click() {this.clicks = (this.clicks || 0) + 1;}});
    return elements.get(id);
  };
  const timer = (fn, ms, repeat = false) => {const id = ++next; timers.set(id, {fn, at: now + ms, repeat: repeat ? ms : 0}); return id;};
  class Socket {
    static CONNECTING = 0; static OPEN = 1; static CLOSING = 2; static CLOSED = 3;
    constructor() {this.readyState = 0; this.sent = []; this.closed = []; this.bufferedAmount = 0; sockets.push(this);}
    send(data) {this.sent.push(data);}
    close(...args) {this.closed.push(args); this.readyState = 2;}
  }
  class Clock extends Date {constructor(...args) {super(...(args.length ? args : [now]));} static now() {return now;}}
  const context = {
    Date: Clock, Math: Object.assign(Object.create(Math), {random: () => 0.5}), console: {info() {}},
    WebSocket: Socket, URLSearchParams, Uint8Array, AbortController, inputEncoder: new TextEncoder(),
    navigator: {onLine: true}, document: {hidden: false, visibilityState: 'visible', addEventListener(type, cb) {events[type] = cb;}, querySelector() {return el('tab');}},
    window: {addEventListener(type, cb) {events[type] = cb;}},
    location: {protocol: 'https:', host: 'test.invalid', reload() {calls.reload++;}},
    setTimeout: timer, setInterval: (fn, ms) => timer(fn, ms, true), clearTimeout: id => timers.delete(id),
    clearInterval: id => timers.delete(id),
    $: el, appView: {style: {display: 'flex'}}, status: {}, wsDot: el('ws-dot'),
    ws: null, currentSession: null, selectedHost: 'local', ptySizeSent: false,
    term: {options: {}, cols: 80, rows: 24, clear() {calls.clear++;}, write(data) {calls.write.push(Buffer.from(data));}, onData() {}},
    fitAddon: {fit() {}}, disconnectOverlay: el('overlay'), disconnectReason: {},
    targetName: () => 'test', updateHostContext() {}, resetCopyMode() {},
    appPath: p => p, hostApi: h => '/api/hosts/' + h, resetWsTimeout() {}, wsTimeoutTimer: null,
    api: async () => {calls.api++; return {sessions: [{id: '$0'}]};},
    showLogin() {}, releaseTarget() {}, loadSessionsList() {},
    lastSentCols: 0, lastSentRows: 0, lastSentAt: 0,
  };
  vm.createContext(context);
  vm.runInContext(section('// ── WS lifecycle logging', '// ─── Plugin Registry') +
    section('function send(d){', 'function sendKey(k){') +
    section('// ─── Disconnect overlay', '// ─── WS timeout reset') +
    section('// ─── Connection ───', '// Debounced + hysteresis') +
    section('// Keep brief app switches', '</script>'), context);
  const run = script => vm.runInContext(script, context);
  const advance = async ms => {
    const end = now + ms;
    for (let count = 0; count < 1000; count++) {
      const due = [...timers].filter(([, t]) => t.at <= end).sort((a, b) => a[1].at - b[1].at)[0];
      if (!due) break;
      const [id, t] = due; timers.delete(id); now = t.at;
      if (t.repeat) timers.set(id, {...t, at: now + t.repeat});
      await t.fn();
    }
    now = end;
  };
  const connect = (id = '$0') => {run(`connect({host:'local',id:${JSON.stringify(id)},name:'test'})`); return sockets.at(-1);};
  const ready = socket => {socket.readyState = 1; socket.onopen(); socket.onmessage({data: JSON.stringify({type: 'ready', connection_id: String(sockets.indexOf(socket) + 1)})});};
  const drop = async (socket, code = 1006, reason = '') => {socket.readyState = 3; await socket.onclose({code, reason, wasClean: false});};
  const visible = value => {context.document.hidden = !value; context.document.visibilityState = value ? 'visible' : 'hidden'; events.visibilitychange();};
  return {context, sockets, calls, events, run, advance, connect, ready, drop, visible, el};
}

test('brief app switch preserves WS; long background releases it and resumes once', async () => {
  const b = browser(), first = b.connect(); b.ready(first);
  b.visible(false); await b.advance(6000);
  assert.equal(first.closed.length, 0);
  b.visible(true);
  assert.equal(b.sockets.length, 1);
  b.visible(false); await b.advance(60000);
  assert.deepEqual(first.closed, [[1000, 'hidden']]);
  await b.advance(60000);
  assert.equal(b.sockets.length, 1);
  b.visible(true); await b.advance(250);
  assert.equal(b.sockets.length, 2);
  assert.equal(b.calls.clear, 1);
});

test('brief network drop retries quickly without REST/clear and flushes final ANSI bytes', async () => {
  const b = browser(), first = b.connect(); b.ready(first);
  first.onmessage({data: Uint8Array.from([27, 91]).buffer});
  await b.drop(first); await b.advance(250);
  assert.equal(b.calls.api, 0);
  assert.equal(b.sockets.length, 2);
  assert.equal(b.calls.clear, 1);
  assert.equal(Buffer.concat(b.calls.write).toString('hex'), '1b5b');
  b.ready(b.sockets[1]);
  await b.advance(50);
  assert.equal(Buffer.concat(b.calls.write).toString('hex'), '1b5b');
  b.connect('$1'); assert.equal(b.calls.clear, 2);
});

test('flapping backs off until stable, rather than resetting on every ready frame', async () => {
  const b = browser(), first = b.connect(); b.ready(first); await b.drop(first);
  await b.advance(250); const second = b.sockets[1]; b.ready(second); await b.drop(second);
  await b.advance(999); assert.equal(b.sockets.length, 2);
  await b.advance(1); assert.equal(b.sockets.length, 3);
  const third = b.sockets[2]; b.ready(third); await b.advance(30000);
  assert.equal(b.run('reconnectAttempts'), 0);
  await b.drop(third); await b.advance(250);
  assert.equal(b.sockets.length, 4);
});

test('hidden/offline retries pause without consuming attempts; online resumes once', async () => {
  const b = browser(), first = b.connect(); b.ready(first); await b.drop(first);
  b.visible(false); await b.advance(1000);
  assert.equal(b.run('reconnectAttempts'), 0);
  assert.equal(b.sockets.length, 1);
  b.context.navigator.onLine = false; b.visible(true); await b.advance(1000);
  assert.equal(b.sockets.length, 1);
  b.context.navigator.onLine = true; b.events.online(); b.events.online();
  await b.advance(250); assert.equal(b.sockets.length, 2);
  b.events.online(); await b.advance(1000); assert.equal(b.sockets.length, 2);
});

test('probe detects half-open WS without waiting for native close; stale close cannot replace recovery', async () => {
  const b = browser(), first = b.connect(); b.ready(first);
  b.visible(false); b.visible(true);
  assert.equal(JSON.parse(first.sent.at(-1)).type, 'ping');
  const staleClose = first.onclose;
  await b.advance(10000); await b.advance(250);
  assert.equal(b.sockets.length, 2);
  assert.equal(b.calls.clear, 1);
  await staleClose({code: 1006, reason: '', wasClean: false});
  await b.advance(1000); assert.equal(b.sockets.length, 2);
});

test('probe pong and background suspension prevent unnecessary reconnects', async () => {
  const b = browser(), first = b.connect(); b.ready(first);
  b.visible(false); b.visible(true);
  const ping = JSON.parse(first.sent.at(-1));
  first.onmessage({data: JSON.stringify({type: 'pong', id: ping.id})});
  await b.advance(10000); assert.equal(first.closed.length, 0);
  b.run('probeSocket()'); b.visible(false);
  await b.advance(15000); assert.equal(first.closed.length, 0);
});

test('stalled handshake is bounded and duplicate foreground events do not restart CONNECTING', async () => {
  const b = browser(); b.connect(); b.visible(false); b.visible(true);
  await b.advance(44999); assert.equal(b.sockets.length, 1);
  await b.advance(1); await b.advance(250);
  assert.equal(b.sockets.length, 2);
  assert.equal(b.calls.api, 1);
});

test('explicit replacement/auth failures stop retry; manual reconnect keeps screen without navigation', async () => {
  const b = browser(), first = b.connect(); b.ready(first);
  await b.drop(first, 1000, 'replaced by new connection');
  await b.advance(10000); assert.equal(b.sockets.length, 1);
  b.el('reconnect-btn').click();
  assert.equal(b.sockets.length, 2);
  assert.equal(b.calls.clear, 1);
  assert.equal(b.calls.reload, 0);
  b.ready(b.sockets[1]);
  await b.drop(b.sockets[1], 1008, 'session expired or cancelled');
  assert.equal(b.el('overlay-button').dataset.action, 'login');
  assert.ok(b.run('wsEvents.some(e=>e.type==="close"&&e.connection_id==="1")'));
  b.run("wsLog('close','code=1006')");
  assert.ok(b.run('wsEvents.length<=WS_EVENT_MAX'));
});

test('retry limit is bounded and stale scheduled retries cannot restart a rejected session', async () => {
  const b = browser(), first = b.connect(); b.ready(first);
  await b.drop(first);
  b.run('reconnectBlocked=true'); await b.advance(1000);
  assert.equal(b.sockets.length, 1);
  b.run('reconnectBlocked=false;reconnectAttempts=MAX_RECONNECT_ATTEMPTS;scheduleAutoReconnect()');
  await b.advance(120000);
  assert.equal(b.sockets.length, 1);
  assert.ok(b.run('wsEvents.some(e=>e.type==="reconnect-giveup")'));
  b.el('reconnect-btn').click();
  assert.equal(b.sockets.length, 2);
});

test('offline suspends a pending probe and online starts a fresh grace period', async () => {
  const b = browser(), first = b.connect(); b.ready(first);
  b.run('probeSocket()'); await b.advance(9000);
  b.context.navigator.onLine = false; b.events.offline();
  await b.advance(21000); assert.equal(first.closed.length, 0);
  b.context.navigator.onLine = true; b.events.online();
  await b.advance(9999); assert.equal(first.closed.length, 0);
  const ping = JSON.parse(first.sent.at(-1));
  first.onmessage({data: JSON.stringify({type: 'pong', id: ping.id})});
  await b.advance(1); assert.equal(first.closed.length, 0);
});

test('explicit missing-session error returns to session list without refreshing', async () => {
  const b = browser(), first = b.connect(); first.readyState = 1; first.onopen();
  first.onmessage({data: JSON.stringify({type: 'error', error: {code: 'SESSION_NOT_FOUND', message: '会话不存在', retryable: false}})});
  await b.drop(first, 1011, 'cannot attach to session');
  assert.equal(b.el('overlay-button').dataset.action, 'sessions');
  assert.equal(b.calls.reload, 0);
});

test('input waits yellow after 1s; matching pong confirms it green without needing terminal echo', async () => {
  const b = browser(), first = b.connect(); b.ready(first);
  assert.equal(b.context.wsDot.className, 'connected');
  assert.equal(b.run('send("secret-input")'), true);
  await b.advance(100);
  assert.ok(first.sent[1] instanceof Uint8Array);
  const ping = JSON.parse(first.sent.at(-1));
  assert.equal(ping.type, 'ping');
  await b.advance(900);
  assert.equal(b.context.wsDot.className, 'pending');
  assert.match(b.context.status.textContent, /等待确认/);
  first.onmessage({data: Uint8Array.from([120]).buffer});
  assert.equal(b.context.wsDot.className, 'pending', 'output is not an input acknowledgement');
  first.onmessage({data: JSON.stringify({type: 'pong', id: ping.id + 1})});
  assert.equal(b.context.wsDot.className, 'pending', 'unmatched pong must not confirm input');
  first.onmessage({data: JSON.stringify({type: 'pong', id: ping.id})});
  assert.equal(b.context.wsDot.className, 'connected');
  assert.equal(first._inputConfirmed, 12);
  assert.match(b.context.wsDot['aria-label'], /正常/);
  assert.ok(b.run('wsEvents.some(e=>e.type==="input-confirmed")'));
  assert.ok(!b.run('JSON.stringify(wsEvents).includes("secret-input")'));
});

test('a pong predating the last input confirms only its own byte watermark', async () => {
  const b = browser(), first = b.connect(); b.ready(first);
  b.run('send("a")'); await b.advance(100);
  const earlier = JSON.parse(first.sent.at(-1));
  b.run('send("bc")'); await b.advance(900);
  assert.equal(b.context.wsDot.className, 'pending');
  first.onmessage({data: JSON.stringify({type: 'pong', id: earlier.id})});
  assert.equal(first._inputConfirmed, 1);
  assert.equal(b.context.wsDot.className, 'pending');
  await b.advance(100);
  const later = JSON.parse(first.sent.at(-1));
  assert.ok(later.id > earlier.id);
  first.onmessage({data: JSON.stringify({type: 'pong', id: later.id})});
  assert.equal(first._inputConfirmed, 3);
  assert.equal(b.context.wsDot.className, 'connected');
});

test('typing on half-open connection starts detection without waiting for the 30s periodic probe', async () => {
  const b = browser(), first = b.connect(); b.ready(first);
  b.run('send("x")');
  await b.advance(1000);
  assert.equal(b.context.wsDot.className, 'pending');
  await b.advance(9100);
  assert.equal(first.closed[0][1], 'probe timeout');
  assert.equal(b.context.wsDot.className, 'connecting');
  await b.advance(250);
  assert.equal(b.sockets.length, 2);
  assert.equal(b.calls.clear, 1);
  assert.equal(b.sockets[1].sent.length, 0, 'uncertain input must never be automatically replayed');
});

test('offline immediately turns logo red and refuses input, online stays yellow until probe confirms', async () => {
  const b = browser(), first = b.connect(); b.ready(first);
  b.context.navigator.onLine = false; b.events.offline();
  assert.equal(b.context.wsDot.className, 'disconnected');
  const sent = first.sent.length;
  assert.equal(b.run('send("x")'), false);
  assert.equal(first.sent.length, sent);
  assert.match(b.context.status.textContent, /离线/);
  b.context.navigator.onLine = true; b.events.online();
  assert.equal(b.context.wsDot.className, 'connecting');
  const ping = JSON.parse(first.sent.at(-1));
  first.onmessage({data: JSON.stringify({type: 'pong', id: ping.id})});
  assert.equal(b.context.wsDot.className, 'connected');
});

test('send exceptions recover and retain metadata without leaking raw error text', async () => {
  const b = browser(), first = b.connect(); b.ready(first);
  first.send = () => {throw new Error('secret network error');};
  assert.equal(b.run('send("sensitive-command")'), false);
  await b.advance(250);
  assert.equal(b.sockets.length, 2);
  assert.ok(!b.run('JSON.stringify(wsEvents).includes("sensitive-command")'));
  assert.ok(!b.run('JSON.stringify(wsEvents).includes("secret network error")'));
});

test('fast confirmed typing stays green and normal probe logging is bounded', async () => {
  const b = browser(), first = b.connect(); b.ready(first);
  for (let i = 0; i < 30; i++) {
    b.run('send("x")'); await b.advance(100);
    const ping = JSON.parse(first.sent.at(-1));
    first.onmessage({data: JSON.stringify({type: 'pong', id: ping.id})});
    assert.equal(b.context.wsDot.className, 'connected');
  }
  assert.equal(first._inputConfirmed, 30);
  assert.equal(b.run('wsEvents.filter(e=>e.type==="probe-ok").length'), 1);
});
