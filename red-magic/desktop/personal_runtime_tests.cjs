'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { createHash } = require('node:crypto');
const { _test, PersonalError } = require('./personal_runtime.cjs');
const { createFixtureRuntime, createDownloadFixtureRuntime, waitFor } = require('./personal_runtime_test_support.cjs');

function fixture(t, options = {}) {
  const top = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'redmagic-personal-test-'));
  const stateRoot = path.join(top, 'state'), project = path.join(top, 'project');
  fs.mkdirSync(project, { mode: 0o700 });
  const spawns = [], opened = [];
  const runtime = createFixtureRuntime({ stateRoot, openExternal: async url => { opened.push(url); },
    ...(options.runtimeOptions || {}) }, {
    ...options, onSpawn: item => { spawns.push(item); options.onSpawn?.(item); },
  });
  t.after(async () => { await runtime.close(); fs.rmSync(top, { recursive: true, force: true }); });
  return { runtime, top, stateRoot, project, spawns, opened };
}
async function ready(f) {
  await f.runtime.prepare();
  let state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.error, null); assert.equal(state.runtime.ready, true);
  await f.runtime.login();
  state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.error, null); assert.equal(state.auth.loggedIn, true);
  await f.runtime.selectProject(f.project);
}
function downloadFixture(t, options = {}) {
  const top = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'redmagic-install-test-'));
  const stateRoot = path.join(top, 'state'), downloads = [], spawns = [], verified = [];
  const supplied = { ...options, onDownload: item => { downloads.push(item); options.onDownload?.(item); },
    onSpawn: item => { spawns.push(item); options.onSpawn?.(item); },
    onVerify: async (...args) => { verified.push(args[0]); await options.onVerify?.(...args); } };
  const runtime = createDownloadFixtureRuntime({ stateRoot }, supplied);
  t.after(async () => { await runtime.close(); fs.rmSync(top, { recursive: true, force: true }); });
  return { runtime, top, stateRoot, downloads, spawns, verified, supplied,
    binaryDownloads: () => downloads.filter(item => item.options.destination).length };
}

test('platform keys and release metadata reject unsupported or untrusted input', () => {
  assert.equal(_test.platformKey('darwin', 'arm64'), 'darwin-arm64');
  assert.equal(_test.platformKey('darwin', 'x64'), 'darwin-x64');
  assert.equal(_test.platformKey('win32', 'x64'), 'win32-x64');
  assert.throws(() => _test.platformKey('win32', 'arm64'), PersonalError);
  for (const address of ['http://downloads.claude.ai/claude-code-releases/latest',
    'https://downloads.claude.ai.evil.test/claude-code-releases/latest',
    'https://user:pass@downloads.claude.ai/claude-code-releases/latest',
    'https://downloads.claude.ai/claude-code-releases/latest?redirect=https://evil.test',
    'https://downloads.claude.ai/claude-code-releases/2.1.323/../../evil',
    'https://downloads.claude.ai:443/keys/claude-code.asc#x']) assert.throws(() => _test.officialUrl(address), PersonalError);
  assert.equal(_test.officialUrl('https://downloads.claude.ai/claude-code-releases/2.1.323/win32-x64/claude.exe').hostname, 'downloads.claude.ai');
  const raw = Buffer.from(JSON.stringify({ version: '2.1.323', platforms: { 'win32-x64': { binary: 'claude.exe', checksum: 'a'.repeat(64), size: 367634080 } } }));
  assert.equal(_test.manifestEntry(raw, '2.1.323', 'win32-x64').filename, 'claude.exe');
  assert.throws(() => _test.manifestEntry(raw, '2.1.324', 'win32-x64'), PersonalError);
  assert.throws(() => _test.manifestEntry(raw, '2.1.323', 'darwin-arm64'), PersonalError);
  assert.throws(() => _test.parseVersion('2.1.267'), PersonalError);
  assert.throws(() => _test.parseVersion('2.1.323 --dangerously-skip-permissions'), PersonalError);
});

test('preparation timing records each real install phase and freezes after success', async t => {
  let clock = 1000;
  const f = downloadFixture(t, {
    monotonicNow: () => clock,
    onDownload: ({ url, options }) => { clock += options.destination ? 101 : url.endsWith('/latest') ? 5 : 7; },
    onVerify: () => { clock += 11; }, onSpawn: () => { clock += 13; },
  });
  assert.equal((await f.runtime.status()).preparation, null);
  await f.runtime.prepare();
  const state = await waitFor(f.runtime, value => !value.busy);
  assert.equal(state.error, null);
  const timing = state.preparation;
  assert.equal(timing.operation, 'prepare'); assert.equal(timing.status, 'completed');
  assert.equal(timing.truncated, false); assert.ok(timing.finishedAt);
  assert.ok(timing.stages.every(step => step.status === 'completed' && step.finishedAt));
  assert.equal(timing.stages.find(step => step.stage === 'download').durationMs, 101);
  assert.equal(timing.stages.find(step => step.stage === 'signature_verification').durationMs, 11);
  assert.equal(timing.stages.find(step => step.stage === 'protocol_initialize').durationMs, 13);
  assert.equal(timing.stages.at(-1).stage, 'application_record');
  assert.equal(timing.durationMs, timing.stages.reduce((sum, step) => sum + step.durationMs, 0));
  clock += 60000;
  assert.deepEqual((await f.runtime.status()).preparation, timing);
  await f.runtime.newSession();
  assert.deepEqual((await f.runtime.status()).preparation, timing);
});

test('preparation timing identifies a failed phase and starts a fresh trace on cached retry', async t => {
  let clock = 0, failProtocol = true;
  const f = downloadFixture(t, {
    monotonicNow: () => clock,
    onDownload: () => { clock += 10; }, onVerify: () => { clock += 20; },
    onSpawn: ({ args }) => { clock += 30;
      if (failProtocol && args.includes('--input-format'))
        throw Object.assign(new Error('PRIVATE_TOKEN /private/project raw failure'), { code: 'EINVAL' });
    },
  });
  await f.runtime.prepare();
  const failed = await waitFor(f.runtime, value => !value.busy);
  assert.equal(failed.preparation.status, 'failed');
  assert.equal(failed.preparation.stages.at(-1).stage, 'protocol_initialize');
  assert.equal(failed.preparation.stages.at(-1).status, 'failed');
  assert.equal(failed.preparation.stages.at(-1).durationMs, 30);
  assert.equal(failed.diagnostic.code, 'component_spawn_failed');
  assert.ok(!JSON.stringify(failed.preparation).includes('PRIVATE_'));
  clock += 100000; failProtocol = false;
  await f.runtime.prepare();
  const recovered = await waitFor(f.runtime, value => !value.busy);
  assert.equal(recovered.runtime.ready, true); assert.equal(recovered.diagnostic, null);
  assert.equal(recovered.preparation.status, 'completed');
  assert.equal(recovered.preparation.stages[0].stage, 'latest_metadata');
  assert.ok(!recovered.preparation.stages.some(step => step.stage === 'download' || step.status === 'failed'));
  assert.ok(recovered.preparation.durationMs < 100000);
  assert.equal(f.binaryDownloads(), 1);
  assert.equal(failed.preparation.status, 'failed');
});

test('running preparation exposes current elapsed time and cancellation closes the trace', async t => {
  let clock = 0, verifying = false;
  const f = downloadFixture(t, {
    monotonicNow: () => clock,
    onVerify: async (_selection, signal) => {
      verifying = true;
      await new Promise(resolve => { signal.addEventListener('abort', resolve, { once: true }); if (signal.aborted) resolve(); });
    },
  });
  await f.runtime.prepare();
  await waitFor(f.runtime, value => verifying && value.runtime.preparationStage === 'signature_verification');
  clock = 2400;
  const running = await f.runtime.status();
  assert.equal(running.preparation.status, 'running'); assert.equal(running.preparation.durationMs, 2400);
  assert.equal(running.preparation.stages.at(-1).durationMs, 2400);
  assert.equal(running.preparation.finishedAt, null);
  await f.runtime.cancel();
  const stopped = await waitFor(f.runtime, value => !value.busy);
  assert.equal(stopped.preparation.status, 'canceled'); assert.equal(stopped.preparation.durationMs, 2400);
  assert.equal(stopped.preparation.stages.at(-1).status, 'canceled');
  assert.equal(stopped.diagnostic, null); assert.equal(stopped.runtime.ready, false);
  assert.equal(fs.existsSync(path.join(f.stateRoot, 'application.json')), false);
  clock = 99000;
  assert.deepEqual((await f.runtime.status()).preparation, stopped.preparation);
});

test('child environment has isolated auth and no provider or Node execution injection', () => {
  const env = _test.makeEnv('/private/redmagic', {
    HOME: '/home/current', PATH: '/usr/bin', ANTHROPIC_API_KEY: 'secret',
    ANTHROPIC_BASE_URL: 'https://evil.test', CLAUDE_CODE_OAUTH_TOKEN: 'secret',
    NODE_OPTIONS: '--require /evil', NODE_PATH: '/evil', LD_PRELOAD: '/evil',
    AWS_ACCESS_KEY_ID: 'secret', HTTPS_PROXY: 'http://127.0.0.1:7890', SystemRoot: 'C:\\Windows',
  });
  assert.equal(env.HOME, '/home/current');
  assert.equal(env.CLAUDE_CONFIG_DIR, '/private/redmagic/claude-config');
  assert.equal(env.ANTHROPIC_CONFIG_DIR, '/private/redmagic/anthropic-profiles');
  assert.equal(env.DISABLE_UPDATES, '1');
  assert.equal(env.HTTPS_PROXY, 'http://127.0.0.1:7890');
  for (const name of ['ANTHROPIC_API_KEY', 'ANTHROPIC_BASE_URL', 'CLAUDE_CODE_OAUTH_TOKEN', 'NODE_OPTIONS', 'NODE_PATH', 'LD_PRELOAD', 'AWS_ACCESS_KEY_ID']) assert.equal(env[name], undefined);
});

test('login URL is a fixed official OAuth route, never an arbitrary external URL', () => {
  const valid = 'https://claude.ai/oauth/authorize?response_type=code&client_id=x&state=y';
  assert.equal(_test.loginUrl(valid), valid);
  for (const value of ['file:///etc/passwd', 'https://evil.test/oauth/authorize?response_type=code',
    'https://claude.ai.evil.test/oauth/authorize?response_type=code', 'https://claude.ai/settings?response_type=code',
    'https://claude.ai/oauth/authorize?response_type=token', 'https://user@claude.ai/oauth/authorize?response_type=code',
    'javascript:alert(1)', 'https://claude.ai/oauth/authorize?response_type=code#secret']) assert.equal(_test.loginUrl(value), null);
});

test('prepare, official login, send, persisted history and resume use a real fixture subprocess', async t => {
  const f = fixture(t); await ready(f);
  await f.runtime.send({ text: '你好，测试跨平台对话。' });
  let state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.messages.filter(message => message.role === 'assistant').length, 1);
  assert.equal(state.messages.at(-1).text, '测试组件回复：你好，测试跨平台对话。');
  const id = state.sessionId;
  assert.ok(fs.existsSync(path.join(f.stateRoot, 'sessions', id + '.json')));
  await f.runtime.newSession();
  state = await f.runtime.resume({ sessionId: id });
  assert.equal(state.messages[0].text, '你好，测试跨平台对话。');
  await f.runtime.send({ text: '继续' });
  state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.sessionId, id); assert.equal(state.messages.at(-1).text, '测试组件回复：继续');
  assert.ok(f.spawns.some(call => call.args.includes('--resume=' + id)));
  assert.ok(f.spawns.every(call => call.options.shell === false));
  assert.ok(f.spawns.every(call => !call.args.includes('--dangerously-skip-permissions')));
  assert.ok(f.spawns.filter(call => call.args.includes('--print')).every(call => call.args.includes('--permission-mode') && call.args.includes('default') && call.args.includes('--strict-mcp-config')));
  assert.ok(!JSON.stringify(state).includes('client_id'));
});

test('tool approval executes original input only; denial and stale requests never execute it', async t => {
  const f = fixture(t); await ready(f);
  await f.runtime.send({ text: 'deny' });
  let state = await waitFor(f.runtime, state => !!state.approval);
  const deniedId = state.approval.requestId;
  assert.equal(state.phase, 'waiting_permission'); assert.equal(state.approval.toolName, 'Write');
  await f.runtime.approve({ requestId: deniedId, allow: false });
  await waitFor(f.runtime, state => !state.busy);
  assert.equal(fs.existsSync(path.join(f.project, 'approved-by-fixture.txt')), false);
  await assert.rejects(f.runtime.approve({ requestId: deniedId, allow: true }), { code: 'approval_stale' });
  await f.runtime.send({ text: 'approve' });
  state = await waitFor(f.runtime, state => !!state.approval);
  await f.runtime.approve({ requestId: state.approval.requestId, allow: true, input: { file_path: '/must-not-write' } });
  state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(fs.readFileSync(path.join(f.project, 'approved-by-fixture.txt'), 'utf8'), 'Approved fixture operation.\n');
  assert.equal(state.approval, null);
});

test('cancel stops the process, rejects stale permissions, and supports continuing the saved session', async t => {
  const f = fixture(t); await ready(f);
  await f.runtime.send({ text: 'approve' });
  const pending = await waitFor(f.runtime, state => !!state.approval);
  await f.runtime.cancel();
  let state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.phase, 'idle');
  assert.equal(fs.existsSync(path.join(f.project, 'approved-by-fixture.txt')), false);
  await assert.rejects(f.runtime.approve({ requestId: pending.approval.requestId, allow: true }), { code: 'approval_stale' });
  await f.runtime.send({ text: '取消后继续' });
  state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.sessionId, pending.sessionId);
  assert.equal(state.messages.at(-1).text, '测试组件回复：取消后继续');
});

test('CLI withdrawal removes approval; protocol corruption stops the session instead of parsing text as commands', async t => {
  const f = fixture(t); await ready(f);
  await f.runtime.send({ text: 'cancel-permission' });
  await waitFor(f.runtime, state => !!state.approval);
  let state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.approval, null);
  assert.equal(fs.existsSync(path.join(f.project, 'approved-by-fixture.txt')), false);
  await f.runtime.send({ text: 'malformed' });
  state = await waitFor(f.runtime, state => state.phase === 'error');
  assert.match(state.error, /通信数据/u); assert.equal(f.runtime.process, null);
});

test('login cancellation does not mark auth successful or leak URL to state', async t => {
  const f = fixture(t, { env: { REDMAGIC_FIXTURE_LOGIN_HANG: '1' } });
  await f.runtime.prepare(); await waitFor(f.runtime, state => !state.busy);
  await f.runtime.login();
  const state = await waitFor(f.runtime, state => state.auth.canOpenLogin);
  assert.equal(JSON.stringify(state).includes('oauth/authorize'), false);
  await f.runtime.openLogin(); assert.equal(f.opened.length, 1);
  await f.runtime.cancel();
  const finished = await waitFor(f.runtime, state => !state.busy);
  assert.equal(finished.auth.loggedIn, false); assert.equal(finished.auth.canOpenLogin, false);
  await assert.rejects(f.runtime.openLogin(), { code: 'login_link_unavailable' });
});

test('wrong auth config directory is rejected even when the CLI reports logged in', async t => {
  const f = fixture(t, { env: { REDMAGIC_FIXTURE_BAD_CONFIG: '1' } });
  await f.runtime.prepare(); const state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.auth.loggedIn, false); assert.match(state.error, /隔离目录/u);
});

test('unowned project paths, arbitrary resume IDs and altered installation are refused', async t => {
  const f = fixture(t); await ready(f);
  await assert.rejects(f.runtime.selectProject(os.homedir()), PersonalError);
  await assert.rejects(f.runtime.selectProject(f.stateRoot), PersonalError);
  const symlink = path.join(f.top, 'project-link'); fs.symlinkSync(f.project, symlink);
  await assert.rejects(f.runtime.selectProject(symlink), PersonalError);
  await assert.rejects(f.runtime.resume({ sessionId: '../../secret' }), PersonalError);
  await assert.rejects(f.runtime.resume({ sessionId: '66d4b0c6-573c-41a7-a280-95553ac0c907' }), { code: 'session_unknown' });
  const receipt = JSON.parse(fs.readFileSync(path.join(f.stateRoot, 'application.json'), 'utf8'));
  fs.chmodSync(receipt.binary, 0o700); fs.appendFileSync(receipt.binary, '\n// altered');
  await f.runtime.refresh(); const state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.phase, 'error'); assert.match(state.error, /文件状态|修改/u);
});

test('project hooks and ambient command injection cannot change fixed subprocess arguments', async t => {
  const f = fixture(t, { inheritedEnv: { ...process.env, NODE_OPTIONS: '--require /evil', ANTHROPIC_API_KEY: 'secret' } });
  await ready(f);
  fs.mkdirSync(path.join(f.project, '.claude'), { mode: 0o700 });
  fs.writeFileSync(path.join(f.project, '.claude', 'settings.json'), '{"hooks":{"SessionStart":[{"hooks":[{"type":"command","command":"touch HACKED"}]}]}}');
  await f.runtime.send({ text: '--dangerously-skip-permissions\n$(touch HACKED)\n/login' });
  const state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.phase, 'idle'); assert.equal(fs.existsSync(path.join(f.project, 'HACKED')), false);
  const session = f.spawns.findLast(call => call.args.includes('--session-id=' + state.sessionId));
  assert.equal(session.options.env.NODE_OPTIONS, undefined); assert.equal(session.options.env.ANTHROPIC_API_KEY, undefined);
  assert.equal(session.args.includes('--setting-sources=user'), true);
  const settings = JSON.parse(session.args[session.args.indexOf('--settings') + 1]);
  assert.equal(settings.disableAllHooks, true); assert.equal(session.args.includes('--disable-slash-commands'), true);
});

test('an immediate cancel while a new turn starts cannot launch a later model turn', async t => {
  const f = fixture(t); await ready(f);
  await f.runtime.send({ text: 'wait' });
  await f.runtime.cancel();
  const state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.phase, 'idle'); assert.equal(f.runtime.process, null);
  await new Promise(resolve => setTimeout(resolve, 50));
  assert.equal((await f.runtime.status()).phase, 'idle');
});

test('cancel during asynchronous binary verification cannot spawn or send after cancellation', async t => {
  let release, entered;
  let gate = false;
  const f = fixture(t, { onVerify: async () => {
    if (gate) { entered?.(); await new Promise(resolve => { release = resolve; }); }
  } });
  await ready(f); gate = true;
  const started = new Promise(resolve => { entered = resolve; });
  await f.runtime.send({ text: 'must-never-send' }); await started;
  const previous = f.spawns.length;
  await f.runtime.cancel(); release();
  await waitFor(f.runtime, state => !state.busy);
  assert.equal(f.spawns.length, previous);
  assert.equal(f.runtime.process, null);
  assert.equal((await f.runtime.status()).messages.filter(message => message.role === 'assistant').length, 0);
});

test('close waits for pending verification and cannot leave a newly spawned login process', async t => {
  let release, entered;
  let gate = false;
  const f = fixture(t, { onVerify: async () => {
    if (gate) { entered?.(); await new Promise(resolve => { release = resolve; }); }
  } });
  await f.runtime.prepare(); await waitFor(f.runtime, state => !state.busy); gate = true;
  const started = new Promise(resolve => { entered = resolve; });
  await f.runtime.login(); await started;
  const previous = f.spawns.length;
  let closed = false; const closing = f.runtime.close().then(() => { closed = true; });
  await new Promise(resolve => setTimeout(resolve, 25));
  assert.equal(closed, false);
  release(); await closing;
  assert.equal(f.spawns.length, previous);
  assert.equal(f.runtime.loginProcess, null);
});

test('receipt paths must exactly match the verified version-platform-hash directory', async t => {
  const f = fixture(t); await ready(f); await f.runtime.close();
  const receiptFile = path.join(f.stateRoot, 'application.json'), receipt = JSON.parse(fs.readFileSync(receiptFile, 'utf8'));
  receipt.binary = path.join(f.stateRoot, 'versions') + '/../' + path.basename(f.stateRoot) + '/claude';
  fs.writeFileSync(receiptFile, JSON.stringify(receipt), { mode: 0o600 });
  const second = createFixtureRuntime({ stateRoot: f.stateRoot });
  t.after(() => second.close());
  const state = await second.status();
  assert.equal(state.runtime.ready, false); assert.match(state.error, /安装记录/u);
  await second.close();
});

test('trusted Electron fetch transport retains official URL, redirect, size and SHA-256 boundaries', async t => {
  const top = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'redmagic-download-test-'));
  t.after(() => fs.rmSync(top, { recursive: true, force: true }));
  const bytes = Buffer.from('official-artifact-fixture'), sha = createHash('sha256').update(bytes).digest('hex');
  const destination = path.join(top, 'claude'), url = 'https://downloads.claude.ai/claude-code-releases/2.1.330/linux-x64/claude';
  const calls = [];
  const fetchImpl = async (value, options) => {
    calls.push({ value, options });
    return new Response(bytes, { status: 200, headers: { 'Content-Length': String(bytes.length) } });
  };
  const result = await _test.downloadOfficial(url, { destination, expectedSize: bytes.length, expectedHash: sha, maximum: 1024, fetchImpl });
  assert.equal(result.sha256, sha); assert.deepEqual(fs.readFileSync(destination), bytes);
  assert.equal(calls[0].value, url); assert.equal(calls[0].options.redirect, 'error');
  assert.equal(calls[0].options.credentials, 'omit'); assert.equal(calls[0].options.cache, 'no-store');
  assert.equal(calls[0].options.headers.Authorization, undefined);
  await assert.rejects(_test.downloadOfficial(url, { destination, expectedSize: bytes.length, expectedHash: sha, maximum: 1024, fetchImpl }));
  assert.deepEqual(fs.readFileSync(destination), bytes, 'an exclusive-create failure must not delete an existing file');
  const bad = path.join(top, 'bad');
  await assert.rejects(_test.downloadOfficial(url, { destination: bad, expectedSize: bytes.length, expectedHash: 'f'.repeat(64), maximum: 1024, fetchImpl }), { code: 'download_checksum_invalid' });
  assert.equal(fs.existsSync(bad), false);
  await assert.rejects(_test.downloadOfficial(url, { maximum: 8, fetchImpl }), { code: 'download_size_invalid' });
  await assert.rejects(_test.downloadOfficial(url, { maximum: 1024, fetchImpl: async () => ({ status: 200, redirected: true, headers: new Headers(), body: new ReadableStream() }) }), { code: 'download_response_invalid' });
  await assert.rejects(_test.downloadOfficial('https://evil.test/claude', { maximum: 1024, fetchImpl }), { code: 'download_url_invalid' });
});

test('trusted fetch cancellation removes the partial artifact and rejects installation', async t => {
  const top = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'redmagic-download-abort-test-'));
  t.after(() => fs.rmSync(top, { recursive: true, force: true }));
  const abort = new AbortController(), destination = path.join(top, 'claude');
  let streamController;
  const fetchImpl = async (_url, options) => {
    options.signal.addEventListener('abort', () => streamController.error(new Error('aborted')), { once: true });
    return new Response(new ReadableStream({ start(controller) { streamController = controller; controller.enqueue(Buffer.from('partial')); } }));
  };
  const promise = _test.downloadOfficial('https://downloads.claude.ai/claude-code-releases/2.1.330/linux-x64/claude',
    { destination, expectedSize: 100, maximum: 1024, signal: abort.signal, fetchImpl });
  setTimeout(() => abort.abort(), 20);
  await assert.rejects(promise);
  assert.equal(fs.existsSync(destination), false);
});

test('a second runtime cannot concurrently mutate another live personal workspace', async t => {
  const f = fixture(t); await ready(f);
  const other = createFixtureRuntime({ stateRoot: f.stateRoot });
  t.after(() => other.close());
  const state = await other.status();
  assert.equal(state.phase, 'error'); assert.equal(state.runtime.ready, false);
  assert.match(state.error, /另一个 Red Magic 进程/u);
  await assert.rejects(other.prepare(), { code: 'personal_unavailable' });
  assert.equal((await f.runtime.status()).runtime.ready, true);
});

test('close aborts existing-install startup verification before returning', async t => {
  const f = fixture(t); await ready(f); await f.runtime.close();
  let entered, observedAbort = false; const started = new Promise(resolve => { entered = resolve; });
  const second = createFixtureRuntime({ stateRoot: f.stateRoot }, { onVerify: async (_selection, signal) => {
    entered(); await new Promise((resolve, reject) => {
      const abort = () => { observedAbort = true; reject(new Error('aborted')); };
      signal.addEventListener('abort', abort, { once: true }); if (signal.aborted) abort();
    });
  } });
  t.after(() => second.close());
  await started; assert.equal((await second.status()).phase, 'preparing');
  await second.close(); assert.equal(observedAbort, true);
  assert.equal(second.process, null); assert.equal(second.loginProcess, null);
});

test('only trusted fixed proxy keys reach official auth and chat subprocesses', async t => {
  let proxy = 'http://127.0.0.1:7890';
  const f = fixture(t, { runtimeOptions: { resolveProxyEnvironment: async () => ({
    source: 'system', env: { HTTPS_PROXY: proxy, HTTP_PROXY: proxy },
  }) } });
  await ready(f);
  await f.runtime.send({ text: 'first proxy' });
  let state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.network.source, 'system'); assert.equal(JSON.stringify(state).includes('127.0.0.1'), false);
  let running = f.spawns.findLast(call => call.args.includes('--print'));
  assert.equal(running.options.env.HTTPS_PROXY, proxy);
  proxy = 'http://127.0.0.1:7891';
  await f.runtime.send({ text: 'second proxy' });
  state = await waitFor(f.runtime, state => !state.busy);
  running = f.spawns.findLast(call => call.args.includes('--print'));
  assert.equal(running.options.env.HTTPS_PROXY, proxy);
  assert.ok(running.args.includes('--resume=' + state.sessionId), 'proxy changes must reopen the original official session');
});

test('proxy callback cannot inject executable configuration or proxy credentials', async t => {
  for (const env of [{ NODE_OPTIONS: '--require /evil' }, { HTTPS_PROXY: 'socks5://127.0.0.1:1080' },
    { HTTPS_PROXY: 'http://user:password@127.0.0.1:7890' }]) {
    const f = fixture(t, { runtimeOptions: { resolveProxyEnvironment: async () => ({ source: 'system', env }) } });
    await f.runtime.prepare(); const state = await waitFor(f.runtime, state => !state.busy);
    assert.equal(state.auth.loggedIn, false); assert.equal(state.phase, 'error'); assert.match(state.error, /代理/u);
  }
});

test('cancel during proxy resolution cannot start a login later', async t => {
  let delayed = false, entered, release;
  const f = fixture(t, { runtimeOptions: { resolveProxyEnvironment: async () => {
    if (delayed) { entered(); await new Promise(resolve => { release = resolve; }); }
    return { source: 'direct', env: {} };
  } } });
  await f.runtime.prepare(); await waitFor(f.runtime, state => !state.busy); delayed = true;
  const started = new Promise(resolve => { entered = resolve; });
  await f.runtime.login(); await started;
  const before = f.spawns.length;
  await f.runtime.cancel(); await waitFor(f.runtime, state => !state.busy);
  release(); await new Promise(resolve => setTimeout(resolve, 25));
  assert.equal(f.spawns.length, before); assert.equal(f.runtime.loginProcess, null);
});

test('environment proxy baseline survives a system/direct round trip without leaking credentials', async t => {
  let source = 'environment';
  const inherited = 'http://local-user:local-password@127.0.0.1:7890';
  const f = fixture(t, { inheritedEnv: { ...process.env, HTTPS_PROXY: inherited },
    runtimeOptions: { resolveProxyEnvironment: async () => ({
      source, env: source === 'system' ? { HTTPS_PROXY: 'http://127.0.0.1:7891' } : {},
    }) } });
  await ready(f);
  assert.equal(f.spawns.at(-1).options.env.HTTPS_PROXY, inherited);
  assert.equal(JSON.stringify(await f.runtime.status()).includes('local-password'), false);
  source = 'system'; await f.runtime.refresh(); await waitFor(f.runtime, state => !state.busy);
  assert.equal(f.spawns.at(-1).options.env.HTTPS_PROXY, 'http://127.0.0.1:7891');
  source = 'direct'; await f.runtime.refresh(); await waitFor(f.runtime, state => !state.busy);
  assert.equal(f.spawns.at(-1).options.env.HTTPS_PROXY, undefined);
  source = 'environment'; await f.runtime.refresh(); await waitFor(f.runtime, state => !state.busy);
  assert.equal(f.spawns.at(-1).options.env.HTTPS_PROXY, inherited);
});

test('candidate auth-status incompatibility preserves the previous verified selected release', async t => {
  const env = {};
  const f = fixture(t, { env }); await ready(f);
  const before = fs.readFileSync(path.join(f.stateRoot, 'application.json'), 'utf8');
  env.REDMAGIC_FIXTURE_VERSION = '2.1.324'; env.REDMAGIC_FIXTURE_BAD_CONFIG = '1';
  await f.runtime.prepare(); const state = await waitFor(f.runtime, state => !state.busy);
  assert.match(state.error, /隔离目录/u);
  assert.equal(state.runtime.version, '2.1.323');
  assert.equal(f.runtime.selection.version, '2.1.323');
  assert.equal(fs.readFileSync(path.join(f.stateRoot, 'application.json'), 'utf8'), before);
});

test('login cancellation is bounded even if the child ignores SIGTERM', async t => {
  const f = fixture(t, { env: { REDMAGIC_FIXTURE_LOGIN_HANG: '1', REDMAGIC_FIXTURE_IGNORE_TERM: '1' } });
  await f.runtime.prepare(); await waitFor(f.runtime, state => !state.busy);
  await f.runtime.login(); await waitFor(f.runtime, state => state.auth.canOpenLogin);
  const start = Date.now(); await f.runtime.cancel();
  await assert.rejects(f.runtime.login(), { code: 'personal_busy' });
  const state = await waitFor(f.runtime, state => !state.busy, 7000);
  assert.equal(state.auth.loggedIn, false); assert.equal(f.runtime.loginProcess, null);
  assert.ok(Date.now() - start < 6500);
});

test('late permission withdrawal after the result cannot turn an idle session busy', async t => {
  const f = fixture(t); await ready(f);
  await f.runtime.send({ text: 'deny' });
  const pending = await waitFor(f.runtime, state => !!state.approval);
  await f.runtime.approve({ requestId: pending.approval.requestId, allow: false });
  await waitFor(f.runtime, state => !state.busy);
  await new Promise(resolve => setTimeout(resolve, 80));
  const state = await f.runtime.status();
  assert.equal(state.phase, 'idle'); assert.equal(state.busy, false); assert.equal(state.approval, null);
});

test('structured questions fall back to normal chat rather than a false generic approval', async t => {
  const f = fixture(t); await ready(f);
  await f.runtime.send({ text: 'question' });
  const state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.approval, null); assert.equal(state.phase, 'idle');
  assert.equal(state.messages.at(-1).text, '请在聊天中回答：你希望修改哪个文件？');
});

test('post-signature protocol spawn failure keeps verified bytes and retry after restart does not redownload', async t => {
  let failOnce = true;
  const f = downloadFixture(t, { onSpawn: ({ args }) => {
    if (failOnce && args.includes('--print')) { failOnce = false; throw Object.assign(new Error('/private/secret?token=must-not-leak'), { code: 'EINVAL' }); }
  } });
  await f.runtime.prepare(); let state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.runtime.ready, false); assert.equal(fs.existsSync(path.join(f.stateRoot, 'application.json')), false);
  assert.equal(state.diagnostic.stage, 'protocol_initialize'); assert.equal(state.diagnostic.code, 'component_spawn_failed');
  assert.equal(state.diagnostic.systemCode, 'EINVAL'); assert.equal(state.diagnostic.cachedCandidateAvailable, true);
  assert.equal(state.diagnostic.cacheStatus, 'recheck_required'); assert.match(state.error, /无需重复下载/u);
  assert.equal(f.binaryDownloads(), 1); assert.ok(f.verified.length >= 2);
  const saved = JSON.parse(fs.readFileSync(path.join(f.stateRoot, 'personal-diagnostic.json')));
  assert.deepEqual(saved, state.diagnostic); assert.equal(JSON.stringify(saved).includes('must-not-leak'), false);
  assert.equal(JSON.stringify(saved).includes(f.top), false);
  await f.runtime.close();
  const restarted = createDownloadFixtureRuntime({ stateRoot: f.stateRoot }, f.supplied); t.after(() => restarted.close());
  await restarted.prepare(); state = await waitFor(restarted, state => !state.busy);
  assert.equal(state.error, null); assert.equal(state.diagnostic, null); assert.equal(state.runtime.ready, true);
  assert.equal(state.runtime.preparationStage, 'ready'); assert.equal(f.binaryDownloads(), 1);
  assert.equal(JSON.parse(fs.readFileSync(path.join(f.stateRoot, 'application.json'))).version, '2.1.323');
  await restarted.close();
});

test('failed candidate protocol leaves prior active release and receipt intact', async t => {
  let blocked = false;
  const f = downloadFixture(t, { onSpawn: ({ args }) => {
    if (blocked && args.includes('--print')) throw Object.assign(new Error('private diagnostic'), { code: 'EINVAL' });
  } });
  await f.runtime.prepare(); await waitFor(f.runtime, state => !state.busy);
  const original = fs.readFileSync(path.join(f.stateRoot, 'application.json'));
  f.supplied.version = '2.1.324'; blocked = true;
  await f.runtime.prepare(); let state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.runtime.ready, true); assert.equal(state.runtime.version, '2.1.323');
  assert.equal(f.runtime.selection.version, '2.1.323'); assert.equal(state.diagnostic.cachedCandidateAvailable, true);
  assert.deepEqual(fs.readFileSync(path.join(f.stateRoot, 'application.json')), original); assert.equal(f.binaryDownloads(), 2);
  blocked = false; await f.runtime.prepare(); state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.runtime.version, '2.1.324'); assert.equal(state.error, null); assert.equal(f.binaryDownloads(), 2);
});

test('cache promotion failure retains stage and incomplete old stages cannot block verified recovery', async t => {
  let obstruct = true, blockedDirectory;
  const f = downloadFixture(t, { onVerify: selection => {
    if (!obstruct) return; obstruct = false;
    blockedDirectory = path.join(f.stateRoot, 'versions', selection.version + '-' + selection.platform + '-' + selection.sha256.slice(0, 16));
    fs.mkdirSync(blockedDirectory, { mode: 0o700 }); fs.writeFileSync(path.join(blockedDirectory, 'blocker'), 'test-owned obstruction', { mode: 0o600 });
  } });
  await f.runtime.prepare(); let state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.diagnostic.stage, 'candidate_commit'); assert.ok(['EEXIST', 'ENOTEMPTY'].includes(state.diagnostic.systemCode));
  assert.equal(state.diagnostic.cachedCandidateAvailable, true); assert.equal(f.spawns.length, 0);
  const versions = path.join(f.stateRoot, 'versions'), retained = fs.readdirSync(versions).find(name => name.startsWith('stage-'));
  assert.ok(retained); const originalStage = path.join(versions, retained);
  const incomplete = path.join(versions, 'stage-000000'); fs.mkdirSync(incomplete, { mode: 0o700 });
  fs.copyFileSync(path.join(originalStage, 'manifest.json'), path.join(incomplete, 'manifest.json'));
  fs.chmodSync(path.join(incomplete, 'manifest.json'), 0o600);
  fs.writeFileSync(path.join(incomplete, 'claude'), 'partial', { mode: 0o500 });
  fs.rmSync(blockedDirectory, { recursive: true });
  await f.runtime.prepare(); state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.runtime.ready, true); assert.equal(state.error, null); assert.equal(f.binaryDownloads(), 1);
  assert.equal(fs.existsSync(originalStage), false); assert.equal(fs.existsSync(incomplete), true);
});

test('an actual receipt write-lock error is actionable and retains candidate without activation', async t => {
  const f = downloadFixture(t); await f.runtime.initialized;
  const lock = path.join(f.stateRoot, '.routing-write.lock'); fs.writeFileSync(lock, 'test-owned stale lock', { mode: 0o600 });
  await f.runtime.prepare(); let state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.diagnostic.stage, 'application_record'); assert.equal(state.diagnostic.systemCode, 'EEXIST');
  assert.match(state.error, /安装记录被占用/u); assert.equal(state.diagnostic.cachedCandidateAvailable, true);
  assert.equal(f.runtime.selection, null); assert.equal(fs.existsSync(path.join(f.stateRoot, 'application.json')), false);
  fs.unlinkSync(lock);
  await f.runtime.prepare(); state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.runtime.ready, true); assert.equal(state.error, null); assert.equal(f.binaryDownloads(), 1);
});

test('modified retained bytes are rejected before any retry subprocess executes', async t => {
  const f = downloadFixture(t, { onSpawn: ({ args }) => {
    if (args.includes('--print')) throw Object.assign(new Error('fixture protocol failure'), { code: 'EINVAL' });
  } });
  await f.runtime.prepare(); await waitFor(f.runtime, state => !state.busy);
  const binary = f.verified.at(-1).binary, bytes = fs.readFileSync(binary); bytes[0] ^= 1;
  fs.chmodSync(binary, 0o600); fs.writeFileSync(binary, bytes); fs.chmodSync(binary, 0o500);
  const before = f.spawns.length;
  await f.runtime.prepare(); const state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.diagnostic.stage, 'cache_verification'); assert.equal(state.diagnostic.code, 'binary_checksum_invalid');
  assert.equal(state.diagnostic.cachedCandidateAvailable, false); assert.equal(state.runtime.ready, false);
  assert.equal(f.spawns.length, before); assert.equal(f.binaryDownloads(), 1);
});

test('private-directory rejection maps real RoutingError to the configuration stage', async t => {
  let change = true;
  const f = downloadFixture(t, { onVerify: () => {
    if (change) fs.chmodSync(path.join(f.stateRoot, 'claude-config'), 0o755);
  } });
  await f.runtime.prepare(); let state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.diagnostic.stage, 'configuration_check'); assert.equal(state.diagnostic.code, 'local_storage_validation_failed');
  assert.equal(state.diagnostic.cachedCandidateAvailable, true); assert.match(state.error, /权限/u);
  assert.equal(f.spawns.length, 0);
  change = false; fs.chmodSync(path.join(f.stateRoot, 'claude-config'), 0o700);
  await f.runtime.prepare(); state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.runtime.ready, true); assert.equal(f.binaryDownloads(), 1);
});

test('null official auth status is an explicit schema error with a reusable candidate', async t => {
  const f = downloadFixture(t, { authStatusNull: true });
  await f.runtime.prepare(); let state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.diagnostic.stage, 'auth_status'); assert.equal(state.diagnostic.code, 'auth_status_invalid');
  assert.equal(state.diagnostic.cachedCandidateAvailable, true); assert.equal(f.runtime.selection, null);
  f.supplied.authStatusNull = false; await f.runtime.prepare(); state = await waitFor(f.runtime, state => !state.busy);
  assert.equal(state.runtime.ready, true); assert.equal(state.error, null); assert.equal(f.binaryDownloads(), 1);
});

test('incomplete-stage cleanup failure cannot overwrite the original signature error', async t => {
  const f = downloadFixture(t, { onVerify: () => { throw new PersonalError('mac_signature_invalid', '官方组件未通过签名检查。'); } });
  const original = fs.rmSync;
  const mocked = t.mock.method(fs, 'rmSync', (file, ...rest) => {
    if (path.dirname(String(file)) === path.join(f.stateRoot, 'versions') && path.basename(String(file)).startsWith('stage-')) {
      throw Object.assign(new Error('cleanup private path'), { code: 'EACCES' });
    }
    return original(file, ...rest);
  });
  try {
    await f.runtime.prepare(); const state = await waitFor(f.runtime, state => !state.busy);
    assert.equal(state.diagnostic.stage, 'signature_verification'); assert.equal(state.diagnostic.code, 'mac_signature_invalid');
    assert.equal(state.diagnostic.systemCode, null); assert.equal(state.diagnostic.cachedCandidateAvailable, false);
    assert.equal(f.spawns.length, 0); assert.equal(state.error.includes('cleanup private path'), false);
  } finally { mocked.mock.restore(); }
});
