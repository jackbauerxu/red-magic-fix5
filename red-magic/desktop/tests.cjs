'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { EventEmitter } = require('node:events');
const policy = require('./policy.cjs');
const { start, lockContents, lockSession, assetResponse, officialProxyEnvironment, personalDiagnosticReport } = require('./main.cjs');
const routing = require('./routing.cjs');
require('./mihomo_tests.cjs');

test('personal CLI adopts one supported system proxy for official hosts and never chooses an implicit direct fallback', () => {
  assert.deepEqual(officialProxyEnvironment(['DIRECT', 'DIRECT', 'DIRECT', 'DIRECT']), { source: 'direct', env: {} });
  const expected = { HTTP_PROXY: 'http://127.0.0.1:7890', HTTPS_PROXY: 'http://127.0.0.1:7890',
    http_proxy: 'http://127.0.0.1:7890', https_proxy: 'http://127.0.0.1:7890' };
  assert.deepEqual(officialProxyEnvironment(Array(4).fill('PROXY 127.0.0.1:7890; DIRECT')), { source: 'system', env: expected });
  assert.equal(officialProxyEnvironment(Array(4).fill('HTTPS proxy.example.com:8443')).env.HTTPS_PROXY, 'https://proxy.example.com:8443');
  assert.equal(officialProxyEnvironment(Array(4).fill('PROXY [::1]:7890')).env.HTTPS_PROXY, 'http://[::1]:7890');
  for (const value of ['SOCKS5 127.0.0.1:7890', 'SOCKS 127.0.0.1:7890', 'PROXY user:secret@host:80',
    'PROXY host:0', 'PROXY host:65536', 'PROXY host:80/path', 'DIRECT\nPROXY host:80', ''])
    assert.throws(() => officialProxyEnvironment(Array(4).fill(value)));
  assert.throws(() => officialProxyEnvironment(['DIRECT', 'PROXY 127.0.0.1:7890', 'DIRECT', 'DIRECT']));
  assert.throws(() => officialProxyEnvironment(['DIRECT']));
});

test('workspace origins reject credentials, paths, controls, schemes and normalized loopback aliases', () => {
  assert.equal(policy.workspaceOrigin('https://WORK.example.com/'), 'https://work.example.com');
  for (const url of ['http://work.example.com', 'https://a@work.example.com', 'https://work.example.com/x',
    'https://work.example.com/?token=a', 'https://work.example.com/#x', 'file:///etc/passwd',
    'https://work.example.com\\evil', ' https://work.example.com', 'https://work.example.com\n',
    'javascript:alert(1)', 'data:text/plain,hello', 'http://127.0.0.1:88']) {
    assert.throws(() => policy.workspaceOrigin(url));
  }
  for (const url of ['http://localhost:88', 'http://127.1:88', 'http://2130706433:88', 'http://0x7f000001:88',
    'http://127.0.0.1.evil.test:88', 'http://127.0.0.1:65536', 'http://127.0.0.1:0']) {
    assert.throws(() => policy.workspaceOrigin(url, true));
  }
  assert.equal(policy.workspaceOrigin('http://127.0.0.1:17877/', true), 'http://127.0.0.1:17877');
  assert.equal(policy.workspaceOrigin('http://[::1]:17877', true), 'http://[::1]:17877');
});

test('network and frame navigation stay inside the selected origin', () => {
  const origin = 'https://work.example.com';
  for (const url of [origin, origin + '/api', 'wss://work.example.com/socket', 'blob:https://work.example.com/id']) {
    assert.equal(policy.allowedRequest(url, origin), true);
  }
  for (const url of ['https://work.example.com.evil.test/', 'https://evil.test', 'https://work.example.com:8443/',
    'http://work.example.com', 'ws://work.example.com/socket', 'wss://evil.test/socket',
    'https://key@work.example.com', 'redmagic://launcher/', 'file:///etc/passwd', 'data:text/html,x']) {
    assert.equal(policy.allowedRequest(url, origin), false, url);
  }
  assert.equal(policy.sameOriginNavigation('blob:https://work.example.com/id', origin), false);
  assert.equal(policy.sameOriginNavigation('https://work.example.com/path#part', origin), true);
});

test('permissions, downloads, popups and cross-origin redirects are refused', () => {
  const ses = new EventEmitter(); ses.webRequest = { onBeforeRequest(fn) { this.check = fn; } };
  for (const name of ['setPermissionCheckHandler', 'setPermissionRequestHandler', 'setDevicePermissionHandler']) {
    ses[name] = fn => { ses[name + 'Value'] = fn; };
  }
  lockSession(ses, url => url === 'https://work.example.com');
  assert.equal(ses.setPermissionCheckHandlerValue(), false);
  assert.equal(ses.setDevicePermissionHandlerValue(), false);
  ses.setPermissionRequestHandlerValue(null, 'camera', value => assert.equal(value, false));
  ses.webRequest.check({ url: 'https://evil.test' }, value => assert.equal(value.cancel, true));
  let blocked = false;
  ses.emit('will-download', { preventDefault() { blocked = true; } });
  assert.equal(blocked, true);
  const contents = new EventEmitter(); contents.setWindowOpenHandler = fn => { contents.open = fn; };
  lockContents(contents, url => url === 'https://work.example.com');
  assert.deepEqual(contents.open({ url: 'https://work.example.com' }), { action: 'deny' });
  for (const name of ['will-navigate', 'will-redirect', 'will-frame-navigate', 'will-attach-webview']) {
    blocked = false;
    contents.emit(name, { url: 'https://evil.test', preventDefault() { blocked = true; } });
    assert.equal(blocked, true, name);
  }
});

test('local protocol exposes only three exact static assets under CSP', async () => {
  const response = assetResponse({ method: 'GET', url: policy.LAUNCHER });
  assert.equal(response.status, 200);
  assert.match(response.headers.get('Content-Security-Policy'), /connect-src 'none'/);
  assert.match(await response.text(), /连接你的工作区/u);
  for (const url of ['redmagic://launcher/main.cjs', 'redmagic://launcher/../package.json',
    'redmagic://other/', 'redmagic://launcher/?file=/etc/passwd']) {
    assert.equal(assetResponse({ method: 'GET', url }).status, 404);
  }
  assert.equal(assetResponse({ method: 'POST', url: policy.LAUNCHER }).status, 404);
});

function fakeElectron() {
  const appData = fs.mkdtempSync(path.join(os.tmpdir(), 'red-magic-fake-app-data-'));
  const app = new EventEmitter(); app.setName = () => {}; app.setPath = () => {};
  app.getPath = () => appData;
  app.enableSandbox = () => { app.sandbox = true; }; app.whenReady = async () => {};
  app.getVersion = () => '4.25.0'; app.quit = () => { app.emit('before-quit'); app.emit('will-quit'); fs.rmSync(appData, { recursive: true, force: true }); };
  const windows = [], sessions = [], handlers = new Map();
  class BrowserWindow extends EventEmitter {
    constructor(options) {
      super(); this.options = options; this.destroyed = false;
      this.webContents = new EventEmitter(); this.webContents.mainFrame = { url: '' };
      this.webContents.setWindowOpenHandler = () => {}; windows.push(this);
    }
    isDestroyed() { return this.destroyed; }
    show() { this.visible = true; }
    hide() { this.visible = false; }
    async loadURL(url) { this.webContents.mainFrame.url = url; this.emit('ready-to-show'); }
    close() { this.destroyed = true; this.emit('closed'); }
  }
  const session = { fromPartition(partition, options) {
    const ses = new EventEmitter(); ses.partition = partition; ses.options = options;
    ses.protocol = { handle() {} }; ses.webRequest = { onBeforeRequest() {} };
    for (const name of ['setPermissionCheckHandler', 'setPermissionRequestHandler', 'setDevicePermissionHandler']) ses[name] = () => {};
    for (const name of ['clearStorageData', 'clearCache', 'closeAllConnections']) ses[name] = async () => { ses[name + 'Called'] = true; };
    sessions.push(ses); return ses;
  } };
  return { app, BrowserWindow, session, protocol: { registerSchemesAsPrivileged() {} },
    ipcMain: { handle(name, fn) { handlers.set(name, fn); } },
    Menu: { setApplicationMenu() {}, buildFromTemplate(value) { return value; } },
    dialog: { showMessageBox: async () => {}, showOpenDialog: async () => ({ canceled: true, filePaths: [] }),
      showSaveDialog: async () => ({ canceled: true }) },
    clipboard: { async writeText(text) { this.text = text; } },
    windows, sessions, handlers };
}

function personalFixture() {
  const calls = [];
  const state = { schema: 1, runtime: { ready: true, version: '2.1.323', verified: true },
    auth: { loggedIn: true }, project: null, phase: 'idle', busy: false,
    sessions: [], messages: [], approval: null, statusText: 'Fixture only', error: null };
  const runtime = {};
  for (const name of ['status', 'refresh', 'prepare', 'login', 'openLogin', 'selectProject',
    'send', 'cancel', 'newSession', 'approve', 'resume']) {
    runtime[name] = async value => { calls.push({ name, value }); return structuredClone(state); };
  }
  runtime.close = () => { calls.push({ name: 'close' }); };
  return { calls, state, runtime };
}

test('personal native operations reject remote windows, subframes, stale pages and extra arguments', async () => {
  const e = fakeElectron(), fixture = personalFixture();
  const control = await start(e, { personalRuntime: fixture.runtime });
  const launcher = control.getLauncher();
  const event = { sender: launcher.webContents, senderFrame: launcher.webContents.mainFrame };
  try {
    const actions = [...e.handlers.keys()].filter(name => name.startsWith('redmagic:personal-'));
    assert.equal(actions.length, 13);
    const attackers = [
      { sender: {}, senderFrame: event.senderFrame },
      { sender: event.sender, senderFrame: { url: policy.LAUNCHER } },
    ];
    for (const channel of actions) {
      for (const attacker of attackers) await assert.rejects(e.handlers.get(channel)(attacker));
    }
    assert.equal(fixture.calls.length, 0);
    for (const channel of ['state', 'refresh', 'prepare', 'open-login', 'cancel', 'new-session', 'choose-project', 'copy-diagnostics', 'export-diagnostics']) {
      const result = await e.handlers.get('redmagic:personal-' + channel)(event, { executable: '/tmp/attacker' });
      assert.equal(result.ok, false);
    }
    for (const [channel, value] of [['login', { method: 'subscription', command: 'unsafe' }],
      ['send', { text: 'test', executable: '/tmp/attacker' }],
      ['approve', { requestId: 'r1', allow: true, input: {} }],
      ['resume', { sessionId: 's1', project: '/tmp/attacker' }]]) {
      assert.equal((await e.handlers.get('redmagic:personal-' + channel)(event, value)).ok, false);
    }
    assert.ok(fixture.calls.every(row => row.name === 'status'));
    event.senderFrame.url = 'https://work.example.com/';
    for (const channel of actions) await assert.rejects(e.handlers.get(channel)(event));
  } finally { e.app.quit(); }
  assert.equal(fixture.calls.at(-1).name, 'close');
});

test('personal diagnostic copy contains only fixed metadata and revalidates its native caller', async () => {
  const e = fakeElectron(), fixture = personalFixture();
  const control = await start(e, { personalRuntime: fixture.runtime });
  const launcher = control.getLauncher();
  const event = { sender: launcher.webContents, senderFrame: launcher.webContents.mainFrame };
  const copy = e.handlers.get('redmagic:personal-copy-diagnostics');
  try {
    assert.equal((await copy(event)).ok, false);
    assert.equal(e.clipboard.text, undefined);
    fixture.state.project = { path: '/private/owner-project', name: 'PRIVATE_PROJECT' };
    fixture.state.messages = [{ text: 'PRIVATE_CONVERSATION' }];
    fixture.state.auth.email = 'PRIVATE_ACCOUNT';
    fixture.state.network = { proxy: 'PRIVATE_PROXY' };
    fixture.state.runtime.binary = '/private/PRIVATE_BINARY';
    fixture.state.runtime.candidateCached = true;
    fixture.state.runtime.preparationStage = 'protocol_initialize';
    fixture.state.diagnostic = { schema: 1, stage: 'protocol_initialize', code: 'component_spawn_failed',
      systemCode: 'EINVAL', at: '2026-11-23T08:30:00.000Z', cachedCandidateAvailable: true,
      cacheStatus: 'verified', message: 'PRIVATE_RAW_ERROR', stack: 'PRIVATE_STACK', token: 'PRIVATE_TOKEN' };
    assert.equal((await copy(event)).copied, true);
    const output = JSON.parse(e.clipboard.text);
    assert.equal(output.product, 'Red Magic');
    assert.equal(output.component.candidateCached, true);
    assert.equal(output.failure.stage, 'protocol_initialize');
    assert.equal(output.failure.systemCode, 'EINVAL');
    assert.equal(output.failure.cachedCandidateAvailable, true);
    assert.ok(!e.clipboard.text.includes('PRIVATE_'));
    assert.ok(!e.clipboard.text.includes('/private/'));
    const before = e.clipboard.text;
    assert.equal((await copy(event, { text: 'renderer-selected text' })).ok, false);
    assert.equal(e.clipboard.text, before);
    fixture.runtime.status = async () => {
      event.senderFrame.url = 'https://attacker.example/';
      return structuredClone(fixture.state);
    };
    assert.equal((await copy(event)).ok, false);
    assert.equal(e.clipboard.text, before);
  } finally { e.app.quit(); }
});

test('diagnostic export allowlists metadata values as well as fields and bounds timing history', () => {
  const at = '2026-12-04T01:02:03.000Z';
  const report = personalDiagnosticReport({ phase: 'PRIVATE_TOKEN',
    runtime: { version: 'https://claude.ai/oauth/authorize?token=PRIVATE_TOKEN',
      availableVersion: '/private/owner/file', preparationStage: 'PRIVATE_STAGE', ready: 'yes' },
    project: '/private/project', messages: [{ text: 'PRIVATE_CUSTOMER_CONVERSATION' }],
    auth: { token: 'PRIVATE_TOKEN' }, env: { PRIVATE_TOKEN: 'secret' },
    preparation: { schema: 1, operation: 'prepare', status: 'completed', startedAt: at,
      finishedAt: '2026-99-99T00:00:00.000Z', durationMs: Infinity, token: 'PRIVATE_TOKEN',
      stages: [ { stage: 'PRIVATE_STAGE', durationMs: 99 },
        { stage: 'protocol_initialize', stageLabel: '/private/project', status: 'PRIVATE_STATUS',
          durationMs: -1, startedAt: 'https://claude.ai/oauth/authorize?state=PRIVATE_TOKEN',
          finishedAt: at, stderr: 'PRIVATE_RAW_ERROR', stack: 'PRIVATE_STACK' } ] },
    diagnostic: { stage: 'PRIVATE_STAGE', code: 'PRIVATE_TOKEN', systemCode: 'PRIVATE_SYSTEM_TOKEN',
      at: '/private/file', message: 'PRIVATE_RAW_ERROR', stack: 'PRIVATE_STACK' },
  }, 'PRIVATE_VERSION');
  assert.equal(report.desktopVersion, null); assert.equal(report.phase, null);
  assert.equal(report.component.version, null); assert.equal(report.component.availableVersion, null);
  assert.equal(report.component.ready, false); assert.equal(report.component.stage, null);
  assert.equal(report.preparation.durationMs, null); assert.equal(report.preparation.finishedAt, null);
  assert.deepEqual(report.preparation.stages, [{ stage: 'protocol_initialize', status: null,
    durationMs: null, startedAt: null, finishedAt: at }]);
  assert.equal(report.failure.code, 'unrecognized_error_code'); assert.equal(report.failure.systemCode, null);
  assert.equal(report.failure.stage, null); assert.equal(report.failure.at, null);
  assert.equal(report.scope, 'personal_runtime_diagnostics'); assert.equal(report.containsConversationBackup, false);
  const text = JSON.stringify(report);
  for (const secret of ['PRIVATE_', '/private/', 'oauth', 'stack', 'stderr']) assert.ok(!text.includes(secret), secret);
  const bounded = personalDiagnosticReport({ preparation: { schema: 1, operation: 'prepare', status: 'running',
    stages: Array.from({ length: 1000 }, () => ({ stage: 'download', durationMs: 10, status: 'completed' })) } }, '4.26.4');
  assert.equal(bounded.preparation.stages.length, 64); assert.equal(bounded.preparation.truncated, true);
  const absent = personalDiagnosticReport(null, '4.26.4');
  assert.equal(absent.preparation, null); assert.equal(absent.failure, null);
});

test('personal diagnostic JSON saves through a native dialog without replacing files or accepting renderer paths', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'redmagic-diagnostic-export-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const e = fakeElectron(), fixture = personalFixture();
  const control = await start(e, { personalRuntime: fixture.runtime }), launcher = control.getLauncher();
  const event = { sender: launcher.webContents, senderFrame: launcher.webContents.mainFrame };
  const save = e.handlers.get('redmagic:personal-export-diagnostics');
  let selected = path.join(directory, 'report.json'), canceled = false, dialogs = 0;
  e.dialog.showSaveDialog = async (window, options) => {
    dialogs++; assert.equal(window, launcher);
    assert.equal(options.defaultPath, 'Red-Magic-Personal-Diagnostics.json');
    assert.deepEqual(options.filters[0].extensions, ['json']);
    return { filePath: selected, canceled };
  };
  try {
    assert.equal((await save(event)).ok, false); assert.equal(dialogs, 0);
    fixture.state.preparation = { schema: 1, operation: 'prepare', status: 'completed',
      durationMs: 123, stages: [{ stage: 'application_record', status: 'completed', durationMs: 3 }] };
    fixture.state.messages = [{ text: 'PRIVATE_CUSTOMER_BODY' }];
    fixture.state.auth.token = 'PRIVATE_OAUTH_TOKEN';
    fixture.state.project = '/private/project';
    assert.equal((await save(event, { filePath: selected })).ok, false); assert.equal(dialogs, 0);
    const result = await save(event);
    assert.equal(result.ok, true); assert.equal(result.exported, true);
    const content = fs.readFileSync(selected, 'utf8'), report = JSON.parse(content);
    assert.equal(report.scope, 'personal_runtime_diagnostics'); assert.equal(report.containsConversationBackup, false);
    assert.equal(report.preparation.durationMs, 123); assert.equal(report.failure, null);
    assert.ok(!content.includes('PRIVATE_')); assert.ok(!content.includes('/private/'));
    if (process.platform !== 'win32') assert.equal(fs.statSync(selected).mode & 0o777, 0o600);
    assert.equal((await save(event)).ok, false); assert.equal(fs.readFileSync(selected, 'utf8'), content);
    if (process.platform !== 'win32') {
      const target = selected; selected = path.join(directory, 'alias.json'); fs.symlinkSync(target, selected);
      assert.equal((await save(event)).ok, false); assert.equal(fs.readFileSync(target, 'utf8'), content);
    }
    selected = path.join(directory, 'canceled.json'); canceled = true;
    assert.equal((await save(event)).canceled, true); assert.equal(fs.existsSync(selected), false);
    canceled = false;
    for (const value of [path.join(directory, 'wrong.conf'), 'relative.json']) {
      selected = value; assert.equal((await save(event)).ok, false); assert.equal(fs.existsSync(value), false);
    }
    assert.equal((await e.handlers.get('redmagic:personal-copy-diagnostics')(event)).copied, true);
    assert.equal(JSON.parse(e.clipboard.text).preparation.status, 'completed');
  } finally { e.app.quit(); }
});

test('diagnostic export serializes native dialogs and revalidates trust after every awaited boundary', async t => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'redmagic-diagnostic-trust-'));
  t.after(() => fs.rmSync(directory, { recursive: true, force: true }));
  const target = path.join(directory, 'unwritten.json');
  const e = fakeElectron(), fixture = personalFixture();
  fixture.state.diagnostic = { stage: 'runtime_operation', code: 'local_system_error' };
  const control = await start(e, { personalRuntime: fixture.runtime }), launcher = control.getLauncher();
  const event = { sender: launcher.webContents, senderFrame: launcher.webContents.mainFrame };
  const save = e.handlers.get('redmagic:personal-export-diagnostics');
  let opened, release, calls = 0;
  const opening = new Promise(resolve => { opened = resolve; });
  e.dialog.showSaveDialog = async () => { calls++; opened(); return new Promise(resolve => { release = resolve; }); };
  try {
    const pending = save(event); await opening;
    assert.equal((await save(event)).ok, false); assert.equal(calls, 1);
    assert.equal((await e.handlers.get('redmagic:personal-choose-project')(event)).ok, false);
    release({ canceled: true }); assert.equal((await pending).canceled, true);
    e.dialog.showSaveDialog = async () => { calls++; event.senderFrame.url = 'https://attacker.example/';
      return { canceled: false, filePath: target }; };
    assert.equal((await save(event)).ok, false); assert.equal(calls, 2);
    assert.equal(fs.existsSync(target), false);
    event.senderFrame.url = policy.LAUNCHER;
    fixture.runtime.status = async () => { event.senderFrame.url = 'https://attacker.example/'; return structuredClone(fixture.state); };
    assert.equal((await save(event)).ok, false); assert.equal(calls, 2);
    assert.equal(fs.existsSync(target), false);
  } finally { e.app.quit(); }
});

test('isolated preload exports a fixed no-argument diagnostic action', async () => {
  const vm = require('node:vm'), calls = []; let bridge;
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, 'preload.cjs'), 'utf8'), {
    require: name => { assert.equal(name, 'electron'); return {
      contextBridge: { exposeInMainWorld: (name, value) => { assert.equal(name, 'redMagic'); bridge = value; } },
      ipcRenderer: { invoke: (...args) => { calls.push(args); return Promise.resolve({ ok: true }); } },
    }; },
  });
  await bridge.personalExportDiagnostics({ filePath: '/private/renderer-selected.json', token: 'PRIVATE_TOKEN' });
  assert.deepEqual(calls, [['redmagic:personal-export-diagnostics']]);
  assert.equal(Object.isFrozen(bridge), true);
});

test('personal project choice comes only from native dialog and revalidates the caller after it closes', async () => {
  const e = fakeElectron(), fixture = personalFixture();
  const control = await start(e, { personalRuntime: fixture.runtime });
  const launcher = control.getLauncher();
  const event = { sender: launcher.webContents, senderFrame: launcher.webContents.mainFrame };
  const choose = e.handlers.get('redmagic:personal-choose-project');
  try {
    assert.equal((await choose(event)).canceled, true);
    assert.ok(!fixture.calls.some(row => row.name === 'selectProject'));
    e.dialog.showOpenDialog = async (_window, options) => {
      assert.deepEqual(options.properties, ['openDirectory', 'dontAddToRecent']);
      return { canceled: false, filePaths: ['/owned/selected-project'] };
    };
    assert.equal((await choose(event)).ok, true);
    assert.deepEqual(fixture.calls.at(-1), { name: 'selectProject', value: '/owned/selected-project' });
    const selected = fixture.calls.filter(row => row.name === 'selectProject').length;
    fixture.state.busy = true;
    assert.equal((await choose(event)).ok, false);
    fixture.state.busy = false;
    e.dialog.showOpenDialog = async () => {
      event.senderFrame.url = 'https://attacker.example/';
      return { canceled: false, filePaths: ['/untrusted/project'] };
    };
    assert.equal((await choose(event)).ok, false);
    assert.equal(fixture.calls.filter(row => row.name === 'selectProject').length, selected);
  } finally { e.app.quit(); }
});

test('personal bridge sends only the declared data and retains the shared local launcher origin', async () => {
  const e = fakeElectron(), fixture = personalFixture();
  const control = await start(e, { personalRuntime: fixture.runtime });
  const launcher = control.getLauncher();
  const event = { sender: launcher.webContents, senderFrame: launcher.webContents.mainFrame };
  try {
    for (const [channel, value] of [['login', { method: 'subscription' }], ['send', { text: '检查所选项目' }],
      ['approve', { requestId: 'request-1', allow: false }], ['resume', { sessionId: 'session-1' }]]) {
      const result = await e.handlers.get('redmagic:personal-' + channel)(event, value);
      assert.equal(result.ok, true);
      assert.deepEqual(fixture.calls.at(-1), { name: channel, value });
    }
    assert.equal(launcher.webContents.mainFrame.url, policy.LAUNCHER);
    const preload = fs.readFileSync(path.join(__dirname, 'preload.cjs'), 'utf8');
    assert.match(preload, /personalChooseProject: \(\) => ipcRenderer\.invoke\('redmagic:personal-choose-project'\)/);
    assert.ok(!/exposeInMainWorld\(['"](?:require|ipcRenderer|child_process)/.test(preload));
  } finally { e.app.quit(); }
});

test('remote window has no preload or IPC authority, uses an ephemeral session, and clears on disconnect', async () => {
  const e = fakeElectron(); const control = await start(e, { allowLoopback: false });
  const launcher = control.getLauncher();
  const event = { sender: launcher.webContents, senderFrame: launcher.webContents.mainFrame };
  try {
    assert.equal(e.app.sandbox, true);
    assert.throws(() => e.handlers.get('redmagic:policy')({ sender: {}, senderFrame: event.senderFrame }));
    await assert.rejects(e.handlers.get('redmagic:connect')({ sender: {}, senderFrame: event.senderFrame }, 'https://work.example.com'));
    const reply = await e.handlers.get('redmagic:connect')(event, 'https://work.example.com');
    assert.equal(reply.ok, true);
    const remote = control.getWorkspace(); const prefs = remote.options.webPreferences;
    assert.equal('preload' in prefs, false); assert.equal(prefs.nodeIntegration, false);
    assert.equal(prefs.sandbox, true); assert.equal(prefs.contextIsolation, true); assert.equal(prefs.webSecurity, true);
    assert.equal(prefs.devTools, false);
    assert.equal(e.sessions.every(s => !s.partition.startsWith('persist:')), true);
    assert.equal(e.sessions.every(s => s.options.cache === false), true);
    const remoteEvent = { sender: remote.webContents, senderFrame: remote.webContents.mainFrame };
    await assert.rejects(e.handlers.get('redmagic:connect')(remoteEvent, 'https://work.example.com'));
    assert.equal((await e.handlers.get('redmagic:connect')(event, 'https://work.example.com')).ok, false);
    const ses = e.sessions[1]; control.disconnect();
    await new Promise(resolve => setImmediate(resolve));
    assert.equal(control.getWorkspace(), null);
    assert.equal(ses.clearStorageDataCalled, true); assert.equal(ses.clearCacheCalled, true);
    assert.equal(ses.closeAllConnectionsCalled, true); assert.equal(launcher.visible, true);
    const reply2 = await e.handlers.get('redmagic:connect')(event, 'https://work.example.com');
    assert.equal(reply2.ok, true);
    assert.notEqual(e.sessions[1].partition, e.sessions[2].partition);
  } finally { control.disconnect(); e.app.quit(); }
  assert.equal(fs.existsSync(control.getTemporaryProfile()), false);
});

test('loopback requires explicit developer mode and certificate errors are rejected', async () => {
  const e = fakeElectron(); const control = await start(e, { allowLoopback: false });
  const local = control.getLauncher(); const event = { sender: local.webContents, senderFrame: local.webContents.mainFrame };
  try {
    const response = await e.handlers.get('redmagic:connect')(event, 'http://127.0.0.1:17877');
    assert.equal(response.ok, false); assert.equal(control.getWorkspace(), undefined);
    let prevented = false, trusted;
    e.app.emit('certificate-error', { preventDefault() { prevented = true; } }, null, 'https://work.example.com', 'bad', {}, value => { trusted = value; });
    assert.equal(prevented, true); assert.equal(trusted, false);
  } finally { e.app.quit(); }
});

test('failed session clearing prevents another connection and does not claim success', async () => {
  const e = fakeElectron(); const control = await start(e, { allowLoopback: false });
  const local = control.getLauncher(); const event = { sender: local.webContents, senderFrame: local.webContents.mainFrame };
  try {
    assert.equal((await e.handlers.get('redmagic:connect')(event, 'https://work.example.com')).ok, true);
    e.sessions[1].clearStorageData = async () => { throw new Error('fixture cleanup failure'); };
    control.disconnect();
    await new Promise(resolve => setImmediate(resolve));
    const response = await e.handlers.get('redmagic:connect')(event, 'https://work.example.com');
    assert.equal(response.ok, false); assert.match(response.message, /清理未能确认/u);
    assert.equal(e.windows.length, 2);
  } finally { e.app.quit(); }
});

test('corrected preset has 36 main plus 6 shared rules, exact order, provenance and no runtime claim', () => {
  const preset = routing.loadPreset(), state = routing.controller(preset).snapshot();
  assert.equal(preset.main.length, 36); assert.equal(preset.shared.length, 6);
  assert.equal(preset.main[7].value, 'claudemcpclient.com'); assert.equal(preset.main[12].value, 'siftscience.com');
  assert.equal(preset.main[23].value, 'us5.datadoghq.com'); assert.equal(preset.shared.at(-1).value, 'cdn.usefathom.com');
  assert.equal(preset.main.filter(row => row.type === 'IP-CIDR').length, 4);
  assert.equal(state.selectedCount, 42); assert.equal(state.policy, 'Claude'); assert.equal(state.includeShared, true);
  assert.equal(state.generated, false); assert.equal(state.outputs, null); assert.equal(state.runtime_verified, false);
  assert.equal(state.system_proxy_modified, false); assert.equal(state.persisted, false);
  assert.equal(preset.sources.images.length, 2); assert.match(preset.sha256, /^[a-f0-9]{64}$/u);
});

test('policy names preserve Unicode but refuse injection, built-in direct actions and hidden control characters', () => {
  for (const value of ['Claude', '日本固定节点 🚀', 'A'.repeat(128), 'Node [1]:US']) assert.equal(routing.policyName(value), value);
  for (const value of ['', 'A'.repeat(129), ' spaced', 'spaced ', 'A,B', 'A\nproxies:', 'A\rB', 'A\tB', 'A\u202eB', 'A\u2028B',
    'A#B', "A'B", 'A"B', 'A\\B', 'DIRECT', 'reject', 'REJECT-DROP', 'REJECT-NEW', 'PASS', 'compatible', 'GLOBAL']) {
    assert.throws(() => routing.policyName(value), routing.RoutingError, value);
  }
});

test('both generated fragments round trip with exactly one policy and canonical no-resolve CIDRs', () => {
  const preset = routing.loadPreset();
  for (const format of ['mihomo', 'shadowrocket']) {
    const value = routing.render([...preset.main, ...preset.shared], '固定出口 🚀', format);
    const parsed = routing.parseFragment(value);
    assert.equal(parsed.rules.length, 42); assert.equal(parsed.policy, '固定出口 🚀'); assert.equal(parsed.format, format);
    assert.equal(parsed.rules.filter(row => row.no_resolve === true).length, 4);
    assert.match(value, /runtime_verified: false; client_applied: false/u);
    assert.deepEqual(parsed.rules, [...preset.main, ...preset.shared]);
    assert.equal(routing.parseFragment(value.replaceAll('\n', '\r\n')).rules.length, 42);
  }
  assert.equal(routing.parseFragment("rules:\n  - 'DOMAIN-SUFFIX,EXAMPLE.com,Claude'\n").rules[0].value, 'example.com');
});

test('fragment parser rejects full credentials configs, mixed policies, unsafe YAML, malformed addresses and duplicate rules', () => {
  const bad = [
    'DOMAIN-SUFFIX,example.com,Claude', 'rules:\n  - DOMAIN-SUFFIX,example.com\n',
    'rules:\n  - DOMAIN-SUFFIX,example.com,Claude\nproxies:\n  - password: SECRET\n',
    '[Rule]\nDOMAIN-SUFFIX,one.example,Claude\nDOMAIN-SUFFIX,two.example,Other\n',
    'rules:\n  - DOMAIN-SUFFIX,example.com,Claude # secret\n',
    'rules:\n  - !!python/object:SECRET\n', 'rules:\n  - &node DOMAIN-SUFFIX,example.com,Claude\n',
    'rules:\n  - DOMAIN-SUFFIX,one.example,Claude\n   - DOMAIN-SUFFIX,two.example,Claude\n',
    '[Rule]\nIP-CIDR,34.8.0.1/16,Claude,no-resolve\n', '[Rule]\nIP-CIDR,034.8.0.0/16,Claude,no-resolve\n',
    '[Rule]\nIP-CIDR,34.8.0.0/33,Claude,no-resolve\n', '[Rule]\nIP-CIDR,34.8.0.0/16,Claude\n',
    '[Rule]\nDOMAIN-SUFFIX,K.example,Claude\n', '[Rule]\nDOMAIN-SUFFIX,*.example.com,Claude\n',
    '[Rule]\nDOMAIN-SUFFIX,EXAMPLE.com,Claude\nDOMAIN-SUFFIX,example.com,Claude\n',
    'rules:\n\t- DOMAIN-SUFFIX,example.com,Claude\n', '[Rule]\rDOMAIN-SUFFIX,example.com,Claude',
    '# x\n'.repeat(1025), 'x'.repeat(routing.MAX_BYTES + 1),
  ];
  for (const text of bad) assert.throws(() => routing.parseFragment(text), routing.RoutingError, text.slice(0, 70));
});

test('session changes are explicit, shared filtering is independent, invalid input is atomic and undo restores prior rules', () => {
  const state = routing.controller();
  const initial = state.snapshot();
  assert.throws(() => state.output({ revision: 0, format: 'mihomo' }));
  const generated = state.generate({ revision: 0, policy: '固定节点', includeShared: false });
  assert.equal(generated.selectedCount, 36); assert.equal(routing.parseFragment(generated.outputs.mihomo).rules.length, 36);
  assert.throws(() => state.generate({ revision: generated.revision, policy: 'DIRECT', includeShared: true }));
  assert.deepEqual(state.snapshot(), generated);
  const imported = state.imported(routing.parseFragment('[Rule]\nDOMAIN-SUFFIX,example.com,UserProxy\nDOMAIN-SUFFIX,cdn.usefathom.com,UserProxy\n'), generated.revision);
  assert.equal(imported.mode, 'imported'); assert.equal(imported.main.length, 1); assert.equal(imported.shared.length, 1);
  assert.equal(imported.generated, false); assert.equal(imported.policy, 'UserProxy');
  const undone = state.undo(imported.revision);
  assert.equal(undone.main.length, 36); assert.equal(undone.policy, generated.policy); assert.equal(undone.includeShared, false);
  const reset = state.reset(undone.revision);
  assert.equal(reset.selectedCount, initial.selectedCount); assert.equal(reset.policy, '固定节点'); assert.equal(reset.generated, false);
  assert.throws(() => state.output({ revision: generated.revision, format: 'mihomo' }));
});

test('native file boundaries reject links, oversized data and invalid UTF-8, and never replace existing files', () => {
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'red-magic-routing-files-'));
  try {
    const file = path.join(directory, 'rules.conf'), value = '[Rule]\nDOMAIN-SUFFIX,example.com,Claude\n';
    fs.writeFileSync(file, value); assert.equal(routing.readFragment(file).rules.length, 1);
    const alias = path.join(directory, 'alias.conf'); fs.symlinkSync(file, alias); assert.throws(() => routing.readFragment(alias));
    fs.unlinkSync(alias); fs.linkSync(file, alias); assert.throws(() => routing.readFragment(file)); fs.unlinkSync(alias);
    fs.writeFileSync(file, Buffer.from([255, 254])); assert.throws(() => routing.readFragment(file));
    fs.writeFileSync(file, 'x'.repeat(routing.MAX_BYTES + 1)); assert.throws(() => routing.readFragment(file));
    const target = path.join(directory, 'new.yaml'), content = routing.render(routing.loadPreset().main, 'Claude', 'mihomo');
    routing.saveFragment(target, content, 'mihomo'); assert.equal(fs.readFileSync(target, 'utf8'), content);
    assert.equal(fs.statSync(target).mode & 0o777, 0o600);
    assert.throws(() => routing.saveFragment(target, 'changed', 'mihomo'));
    assert.equal(fs.readFileSync(target, 'utf8'), content);
  } finally { fs.rmSync(directory, { recursive: true, force: true }); }
});

test('all routing IPC rejects other windows and same-window subframes before any native access', async () => {
  const e = fakeElectron(), control = await start(e), local = control.getLauncher();
  const events = [{ sender: {}, senderFrame: local.webContents.mainFrame },
    { sender: local.webContents, senderFrame: { url: policy.LAUNCHER } }];
  let nativeCalls = 0;
  e.dialog.showOpenDialog = e.dialog.showSaveDialog = e.clipboard.writeText = async () => { nativeCalls += 1; };
  try {
    const entries = [...e.handlers].filter(([name]) => name.startsWith('redmagic:routing-') || name.startsWith('redmagic:proxy-'));
    assert.equal(entries.length, 13);
    for (const [name, handler] of entries) for (const event of events) {
      await assert.rejects(async () => handler(event, { revision: 0, format: 'mihomo', policy: 'Claude', includeShared: true }), /不受信任/u, name);
    }
    assert.equal(nativeCalls, 0);
  } finally { e.app.quit(); }
});

test('trusted launcher cannot pass arbitrary file paths or content through routing IPC', async () => {
  const e = fakeElectron(), control = await start(e), local = control.getLauncher();
  const event = { sender: local.webContents, senderFrame: local.webContents.mainFrame };
  let nativeCalls = 0;
  e.dialog.showOpenDialog = e.dialog.showSaveDialog = e.clipboard.writeText = async () => { nativeCalls += 1; };
  try {
    const state = e.handlers.get('redmagic:routing-generate')(event, { revision: 0, policy: 'Claude', includeShared: true }).state;
    assert.equal((await e.handlers.get('redmagic:routing-import')(event, { revision: state.revision, filePath: '/private/credentials' })).ok, false);
    assert.equal((await e.handlers.get('redmagic:routing-export')(event, { revision: state.revision, format: 'mihomo', filePath: '/private/config.yaml' })).ok, false);
    assert.equal((await e.handlers.get('redmagic:routing-copy')(event, { revision: state.revision, format: 'mihomo', content: 'unvalidated' })).ok, false);
    assert.equal(nativeCalls, 0);
    assert.deepEqual(e.handlers.get('redmagic:routing-state')(event).state, state);
  } finally { e.app.quit(); }
});

test('dialog cancellation and invalid imports retain existing state without file or credential disclosure', async () => {
  const e = fakeElectron(), control = await start(e), local = control.getLauncher();
  const event = { sender: local.webContents, senderFrame: local.webContents.mainFrame };
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'red-magic-routing-cancel-'));
  try {
    const generate = e.handlers.get('redmagic:routing-generate');
    const initial = generate(event, { revision: 0, policy: '固定节点', includeShared: true }).state;
    const canceled = await e.handlers.get('redmagic:routing-import')(event, { revision: initial.revision });
    assert.equal(canceled.canceled, true); assert.deepEqual(canceled.state, initial);
    const exported = await e.handlers.get('redmagic:routing-export')(event, { revision: initial.revision, format: 'mihomo' });
    assert.equal(exported.canceled, true); assert.equal(fs.readdirSync(directory).length, 0);
    const bad = path.join(directory, 'bad.yaml'); fs.writeFileSync(bad, 'proxies:\n  - password: PRIVATE_SECRET\n');
    e.dialog.showOpenDialog = async () => ({ canceled: false, filePaths: [bad] });
    const rejected = await e.handlers.get('redmagic:routing-import')(event, { revision: initial.revision });
    assert.equal(rejected.ok, false); assert.deepEqual(rejected.state, initial); assert.ok(!JSON.stringify(rejected).includes('PRIVATE_SECRET'));
    const copied = await e.handlers.get('redmagic:routing-copy')(event, { revision: initial.revision, format: 'shadowrocket' });
    assert.equal(copied.copied, true); assert.equal(e.clipboard.text, initial.outputs.shadowrocket);
  } finally { e.app.quit(); fs.rmSync(directory, { recursive: true, force: true }); }
});

test('native export writes only the exact generated fragment and an existing proxy config is preserved', async () => {
  const e = fakeElectron(), control = await start(e), local = control.getLauncher();
  const event = { sender: local.webContents, senderFrame: local.webContents.mainFrame };
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'red-magic-routing-export-'));
  try {
    const state = e.handlers.get('redmagic:routing-generate')(event, { revision: 0, policy: '固定节点', includeShared: false }).state;
    const file = path.join(directory, 'export.yaml');
    e.dialog.showSaveDialog = async () => ({ canceled: false, filePath: file });
    const handler = e.handlers.get('redmagic:routing-export');
    const result = await handler(event, { revision: state.revision, format: 'mihomo' });
    assert.equal(result.exported, true); assert.equal(result.runtime_verified, false);
    assert.equal(fs.readFileSync(file, 'utf8'), state.outputs.mihomo);
    const rejected = await handler(event, { revision: state.revision, format: 'mihomo' });
    assert.equal(rejected.ok, false); assert.equal(fs.readFileSync(file, 'utf8'), state.outputs.mihomo);
  } finally { e.app.quit(); fs.rmSync(directory, { recursive: true, force: true }); }
});

test('state revision and sender are rechecked after native dialogs before a file is read or written', async () => {
  const e = fakeElectron(), control = await start(e), local = control.getLauncher();
  const event = { sender: local.webContents, senderFrame: local.webContents.mainFrame };
  const directory = fs.mkdtempSync(path.join(os.tmpdir(), 'red-magic-routing-stale-'));
  try {
    let resolveDialog;
    e.dialog.showSaveDialog = () => new Promise(resolve => { resolveDialog = resolve; });
    const first = e.handlers.get('redmagic:routing-generate')(event, { revision: 0, policy: 'First', includeShared: true }).state;
    const pending = e.handlers.get('redmagic:routing-export')(event, { revision: first.revision, format: 'mihomo' });
    const second = e.handlers.get('redmagic:routing-generate')(event, { revision: first.revision, policy: 'Second', includeShared: false }).state;
    const file = path.join(directory, 'must-not-exist.yaml'); resolveDialog({ canceled: false, filePath: file });
    const result = await pending; assert.equal(result.ok, false); assert.equal(result.state.policy, 'Second'); assert.equal(fs.existsSync(file), false);
    e.dialog.showOpenDialog = () => new Promise(resolve => { resolveDialog = resolve; });
    const pendingImport = e.handlers.get('redmagic:routing-import')(event, { revision: second.revision });
    const third = e.handlers.get('redmagic:routing-generate')(event, { revision: second.revision, policy: 'Third', includeShared: true }).state;
    const originalRead = routing.readFragment; let readCalls = 0;
    try {
      routing.readFragment = () => { readCalls += 1; throw new Error('must not read'); };
      resolveDialog({ canceled: false, filePaths: [file] });
      assert.equal((await pendingImport).ok, false); assert.equal(readCalls, 0);
    } finally { routing.readFragment = originalRead; }
    const revoked = e.handlers.get('redmagic:routing-export')(event, { revision: third.revision, format: 'mihomo' });
    event.senderFrame.url = 'https://untrusted.example/'; resolveDialog({ canceled: false, filePath: file });
    await assert.rejects(revoked, /不受信任/u); assert.equal(fs.existsSync(file), false);
  } finally { e.app.quit(); fs.rmSync(directory, { recursive: true, force: true }); }
});
