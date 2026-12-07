'use strict';
// Opt-in real Electron GUI acceptance using the real desktop modules and a
// synthetic CLI subprocess. No account, model, official download, or proxy call.
// Required: RED_MAGIC_ELECTRON, RED_MAGIC_DESKTOP_REPORT.
// Optional: RED_MAGIC_DESKTOP_SOURCE (packaged resources/app),
// RED_MAGIC_PLAYWRIGHT_MODULE, RED_MAGIC_DESKTOP_SCREENSHOT_DIR.
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const { fileURLToPath } = require('node:url');
const assert = require('node:assert/strict');
const { createHash } = require('node:crypto');
const { _electron } = require(process.env.RED_MAGIC_PLAYWRIGHT_MODULE || 'playwright');
const executablePath = process.env.RED_MAGIC_ELECTRON;
const reportPath = process.env.RED_MAGIC_DESKTOP_REPORT;
if (!executablePath || !reportPath) throw new Error('Set RED_MAGIC_ELECTRON and RED_MAGIC_DESKTOP_REPORT explicitly.');
const desktopDirectory = fs.realpathSync(process.env.RED_MAGIC_DESKTOP_SOURCE || __dirname);
const runtimeFiles = ['package.json', 'main.cjs', 'policy.cjs', 'preload.cjs', 'welcome.html', 'welcome.js', 'welcome.css',
  'routing.cjs', 'routing_storage.cjs', 'mihomo.cjs', 'claude-routing-preset.json', 'windows_fs.cjs',
  'windows_fs_helper.exe', 'windows_fs_helper.sha256.json', 'personal_runtime.cjs'];
const sourceSha256 = Object.fromEntries(runtimeFiles.map(name => [name,
  createHash('sha256').update(fs.readFileSync(path.join(desktopDirectory, name))).digest('hex')]));
const packageMetadata = JSON.parse(fs.readFileSync(path.join(desktopDirectory, 'package.json'), 'utf8'));
const report = {
  schema: 1, product: 'Red Magic', version: packageMetadata.version, status: 'running',
  test: 'real Electron UI, preload, main, runtime and real synthetic CLI subprocess',
  platform: process.platform + '-' + process.arch, electron_version: null,
  chromium_sandbox_requested: true, production_source_directory: desktopDirectory,
  packaged_source_sha256: sourceSha256,
  test_harness_sha256: createHash('sha256').update(fs.readFileSync(__filename)).digest('hex'),
  test_bootstrap_sha256: createHash('sha256').update(fs.readFileSync(path.join(__dirname, 'personal_runtime_acceptance_bootstrap.cjs'))).digest('hex'),
  real_customer: false, model_called: false, real_official_login: false,
  real_official_component_installed: false, official_signature_acceptance: false,
  production_packaged_startup_without_injection: false,
  native_platform_coverage: process.platform === 'linux' ? 'Linux Electron only; no native Mac/Windows acceptance' : process.platform,
  fixture_injection: 'trusted main-process constructor only; no renderer, IPC, environment or CLI injection route in production',
  native_dialog_choices: 'controlled test responses pointing to an owned temporary project',
  proxy_core_started: false, system_proxy_modified: false,
  checks: [], screenshots: [], layouts: [], close_receipts: [],
};
const tick = milliseconds => new Promise(resolve => setTimeout(resolve, milliseconds));
let app, page, top, qaApp, project, personalDirectory, routingDirectory, appData;
let launchNumber = 0, currentCloseReceipt, lastState;
const pageErrors = [];
const screenshotDirectory = path.resolve(process.env.RED_MAGIC_DESKTOP_SCREENSHOT_DIR || path.join(path.dirname(reportPath), 'internal-personal-gui'));

async function waitState(predicate, label, timeout = 15000) {
  const end = Date.now() + timeout;
  while (Date.now() < end) {
    const response = await page.evaluate(() => window.redMagic.personalState());
    assert.equal(response.ok, true, 'personal state IPC succeeds');
    lastState = response.state;
    if (predicate(lastState)) return lastState;
    await tick(60);
  }
  throw new Error(label + ' timed out: ' + JSON.stringify({ phase: lastState?.phase, statusText: lastState?.statusText, error: lastState?.error }));
}
async function state() {
  const response = await page.evaluate(() => window.redMagic.personalState());
  assert.equal(response.ok, true); return response.state;
}
async function diagnostics() {
  return app.evaluate(() => {
    const fixture = globalThis.__redMagicPersonalAcceptance;
    if (!fixture) return null;
    return { ...fixture.diagnostics, processPid: fixture.runtime.process?.child?.pid || null,
      loginPid: fixture.runtime.loginProcess?.pid || null };
  });
}
async function buttonReady(id) { await page.locator('#' + id + ':not([disabled])').waitFor(); }
async function send(text) {
  await page.locator('#personal-tab').click();
  await page.locator('#personal-prompt:not([disabled])').waitFor();
  const before = (await state()).messages.filter(item => item.role === 'user').length;
  await page.locator('#personal-prompt').fill(text);
  await buttonReady('personal-send');
  await page.locator('#personal-send').click();
  return waitState(value => value.messages.filter(item => item.role === 'user').length === before + 1, 'task accepted');
}
async function reply(expected) {
  const finished = await waitState(value => !value.busy && value.messages.some(item => item.role === 'assistant' && item.text === expected), 'fixture reply');
  assert.equal(finished.error, null);
  await page.locator('.personal-message[data-role="assistant"] .personal-message-text').filter({ hasText: expected }).last().waitFor();
  return finished;
}
async function capture(name) {
  const file = path.join(screenshotDirectory, name + '.png');
  await page.screenshot({ path: file, fullPage: true }); report.screenshots.push(file);
}
function running(pid) {
  if (!Number.isInteger(pid) || pid < 1) return false;
  try { process.kill(pid, 0); return true; } catch (error) { if (error.code === 'ESRCH') return false; throw error; }
}
async function waitLiveProcess(label, timeout = 15000) {
  const end = Date.now() + timeout;
  let observedPid = null, observedState = null;
  while (Date.now() < end) {
    const observed = await diagnostics();
    observedPid = observed?.processPid || null;
    if (Number.isInteger(observedPid) && observedPid > 0 && running(observedPid)) return observedPid;
    observedState = await state();
    await tick(60);
  }
  throw new Error(label + ' timed out waiting for a live CLI child: ' + JSON.stringify({
    processPid: observedPid, phase: observedState?.phase, statusText: observedState?.statusText, error: observedState?.error,
  }));
}
async function waitStopped(pid, label) {
  assert.ok(Number.isInteger(pid) && pid > 0, label + ' had a live child PID');
  const end = Date.now() + 7000;
  while (Date.now() < end && running(pid)) await tick(60);
  assert.equal(running(pid), false, label + ' child exited');
}
async function launch() {
  launchNumber += 1;
  currentCloseReceipt = path.join(top, 'close-' + launchNumber + '.json');
  const startupError = path.join(top, 'startup-' + launchNumber + '.txt');
  fs.writeFileSync(path.join(qaApp, 'acceptance-config.json'), JSON.stringify({ desktopDirectory,
    personalDirectory, routingDirectory, closeReceipt: currentCloseReceipt, startupError, runtimeFiles }), { mode: 0o600 });
  const env = { ...process.env, XDG_CONFIG_HOME: appData };
  delete env.ELECTRON_RUN_AS_NODE;
  app = await _electron.launch({ executablePath,
    args: [...(process.platform === 'linux' ? ['--ozone-platform=headless'] : []), qaApp],
    env, chromiumSandbox: true, timeout: 25000 });
  page = await app.firstWindow({ timeout: 20000 });
  page.on('pageerror', error => pageErrors.push(error.message));
  page.setDefaultTimeout(15000);
  const found = await diagnostics();
  if (!found) throw new Error('The executable ignored the disposable QA app argument. Use an unpackaged Electron binary for RED_MAGIC_ELECTRON, and pass the packaged resources/app via RED_MAGIC_DESKTOP_SOURCE.');
  assert.deepEqual(found.sourceSha256, sourceSha256, 'Electron is loading the same 15 production files hashed by the driver');
  assert.equal(found.runtimeModule, path.join(desktopDirectory, 'personal_runtime.cjs'));
  const identity = await app.evaluate(({ app }) => ({ version: app.getVersion(), electron: process.versions.electron, platform: process.platform + '-' + process.arch }));
  assert.equal(identity.version, packageMetadata.version); report.electron_version = identity.electron;
  assert.equal(identity.platform, report.platform);
  await page.locator('#personal-tab').waitFor();
  await waitState(value => Boolean(value.runtime), 'initial state');
  await page.setViewportSize({ width: 1040, height: 850 });
  return found;
}
async function closeAndCheck(childPid, label) {
  const receipt = currentCloseReceipt;
  await app.close(); app = null; page = null;
  await waitStopped(childPid, label);
  assert.equal(fs.existsSync(receipt), true, 'production main called runtime.close');
  const evidence = JSON.parse(fs.readFileSync(receipt, 'utf8'));
  assert.ok(evidence.closeCalls >= 1); assert.equal(evidence.closeCompleted, true); assert.equal(evidence.closeError, null);
  assert.equal(evidence.childPidAtClose, childPid);
  report.close_receipts.push({ ...evidence, label });
}

(async () => {
  try {
    fs.mkdirSync(path.dirname(path.resolve(reportPath)), { recursive: true });
    fs.mkdirSync(screenshotDirectory, { recursive: true, mode: 0o700 });
    top = fs.mkdtempSync(path.join(fs.realpathSync(os.tmpdir()), 'redmagic-personal-electron-'));
    qaApp = path.join(top, 'qa-app'); project = path.join(top, 'owned-project');
    personalDirectory = path.join(top, 'personal'); routingDirectory = path.join(top, 'routing'); appData = path.join(top, 'appdata');
    for (const directory of [qaApp, project, appData]) fs.mkdirSync(directory, { mode: 0o700 });
    fs.writeFileSync(path.join(project, 'README.md'), '# Synthetic project\n', { mode: 0o600 });
    fs.writeFileSync(path.join(qaApp, 'package.json'), JSON.stringify({ name: 'redmagic-personal-acceptance', version: packageMetadata.version, main: 'bootstrap.cjs' }), { mode: 0o600 });
    fs.copyFileSync(path.join(__dirname, 'personal_runtime_acceptance_bootstrap.cjs'), path.join(qaApp, 'bootstrap.cjs'));
    for (const name of ['personal_runtime_fixture.cjs', 'personal_runtime_test_support.cjs']) fs.copyFileSync(path.join(__dirname, name), path.join(qaApp, name));
    // Test support resolves the exact production runtime, without copying or editing it.
    fs.writeFileSync(path.join(qaApp, 'personal_runtime.cjs'), "'use strict';\nmodule.exports = require(" + JSON.stringify(path.join(desktopDirectory, 'personal_runtime.cjs')) + ');\n', { mode: 0o600 });

    await launch();
    const initial = await state();
    assert.equal(initial.runtime.ready, false); assert.equal(initial.auth.loggedIn, false); assert.equal(initial.project, null);
    assert.equal(await page.locator('#personal-tab').getAttribute('aria-selected'), 'true');
    assert.equal(await page.locator('#personal-panel').isVisible(), true); assert.equal(await page.locator('#workspace-panel').isVisible(), false);
    assert.equal(await page.locator('#routing-panel').isVisible(), false); assert.equal(await page.locator('#personal-send').isDisabled(), true);
    await page.locator('#version').filter({ hasText: packageMetadata.version }).waitFor();
    const localPreferences = await app.evaluate(({ BrowserWindow }) => {
      const window = BrowserWindow.getAllWindows().find(item => item.webContents.getURL() === 'redmagic://launcher/');
      const prefs = window.webContents.getLastWebPreferences();
      const rawPreferences = {};
      for (const [key, value] of Object.entries(prefs)) {
        if (value === undefined) rawPreferences[key] = { valueType: 'undefined' };
        else {
          try { rawPreferences[key] = JSON.parse(JSON.stringify(value)); }
          catch { rawPreferences[key] = { valueType: typeof value, constructorName: value?.constructor?.name || null }; }
        }
      }
      const session = window.webContents.session;
      let registeredPreloads = null, registeredPreloadsError = null;
      try {
        if (typeof session.getPreloadScripts === 'function') registeredPreloads = session.getPreloadScripts();
        else if (typeof session.getPreloads === 'function') registeredPreloads = session.getPreloads();
      } catch (error) { registeredPreloadsError = String(error.message); }
      return { sandbox: prefs.sandbox, contextIsolation: prefs.contextIsolation, nodeIntegration: prefs.nodeIntegration,
        preload: typeof prefs.preload === 'string' ? prefs.preload : null,
        preloadURL: typeof prefs.preloadURL === 'string' ? prefs.preloadURL : null,
        webContentsId: window.webContents.id, url: window.webContents.getURL(),
        rawPreferenceKeys: Object.keys(prefs), rawPreferences, registeredPreloads, registeredPreloadsError };
    });
    // Retain the actual Electron 45 preference shape even if an assertion fails.
    report.local_preferences = localPreferences;
    const native = await diagnostics();
    report.preload_evidence = { constructedWindows: native.constructedWindows, preloadErrors: native.preloadErrors,
      evidenceMethod: 'unchanged BrowserWindow constructor arguments and preload SHA256 + actual isolated bridge IPC handshake; session list is diagnostic only' };
    const bridge = await page.evaluate(async () => ({ node: typeof require, process: typeof process,
      personalSend: typeof window.redMagic.personalSend, frozen: Object.isFrozen(window.redMagic),
      personalMethods: Object.keys(window.redMagic).filter(name => name.startsWith('personal')).sort(),
      policy: await window.redMagic.policy() }));
    report.preload_evidence.bridge = bridge;
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2) + '\n');
    assert.equal(localPreferences.sandbox, true); assert.equal(localPreferences.contextIsolation, true); assert.equal(localPreferences.nodeIntegration, false);
    const expectedPreload = path.join(desktopDirectory, 'preload.cjs');
    const constructed = native.constructedWindows.filter(item => item.webContentsId === localPreferences.webContentsId);
    assert.equal(constructed.length, 1, 'one observed production constructor for the actual local page');
    assert.equal(constructed[0].preload, expectedPreload, 'production main passed the exact shipped preload to the real Electron constructor');
    assert.equal(constructed[0].preloadSha256, sourceSha256['preload.cjs']);
    assert.equal(constructed[0].sandbox, true); assert.equal(constructed[0].contextIsolation, true); assert.equal(constructed[0].nodeIntegration, false);
    if (localPreferences.preload !== null) assert.equal(localPreferences.preload, expectedPreload);
    if (localPreferences.preloadURL !== null) assert.equal(fileURLToPath(localPreferences.preloadURL), expectedPreload);
    assert.deepEqual(native.preloadErrors, []);
    assert.equal(bridge.node, 'undefined'); assert.equal(bridge.process, 'undefined'); assert.equal(bridge.personalSend, 'function'); assert.equal(bridge.frozen, true);
    assert.deepEqual(bridge.personalMethods, ['personalApprove', 'personalCancel', 'personalChooseProject', 'personalCopyDiagnostics', 'personalExportDiagnostics', 'personalLogin', 'personalNewSession',
      'personalOpenLogin', 'personalPrepare', 'personalRefresh', 'personalResume', 'personalSend', 'personalState'].sort());
    assert.equal(bridge.policy.version, packageMetadata.version); assert.equal(bridge.policy.allowLoopback, false);
    await capture('Personal-Initial-v4261');
    report.checks.push('default_personal_page_version_and_all_15_loaded_runtime_hashes');
    report.checks.push('real_sandboxed_local_preload_and_ready_gates');

    await page.locator('#personal-prepare').click();
    const prepared = await waitState(value => value.runtime.ready && !value.busy, 'fixture component preparation');
    assert.equal(prepared.error, null); assert.equal(prepared.runtime.version, '2.1.323');
    await page.locator('#personal-runtime-mark').filter({ hasText: '已就绪' }).waitFor();
    assert.ok(!(await page.locator('#personal-status').innerText()).includes('正在准备官方组件…'));
    assert.equal(prepared.preparation.status, 'completed');
    await page.locator('#personal-diagnostics summary').click();
    assert.ok((await page.locator('#personal-diagnostics-text').innerText()).includes('总耗时'));
    const diagnosticFile = path.join(top, 'personal-diagnostics.json');
    await app.evaluate(({ dialog }, filePath) => {
      dialog.showSaveDialog = async () => ({ canceled: false, filePath });
    }, diagnosticFile);
    await page.locator('#personal-export-diagnostics').click();
    await page.locator('#personal-diagnostics-copy-status').filter({ hasText: '诊断 JSON 已保存' }).waitFor();
    const diagnosticReport = JSON.parse(fs.readFileSync(diagnosticFile, 'utf8'));
    assert.equal(diagnosticReport.scope, 'personal_runtime_diagnostics');
    assert.equal(diagnosticReport.containsConversationBackup, false);
    assert.equal(diagnosticReport.preparation.status, 'completed');
    assert.ok(diagnosticReport.preparation.stages.some(step => step.stage === 'protocol_initialize'));
    assert.equal(JSON.stringify(diagnosticReport).includes(top), false);
    report.checks.push('real_gui_preparation_timing_and_diagnostic_json_export_with_stubbed_native_dialog');
    await page.locator('#personal-diagnostics summary').click();
    await buttonReady('personal-login');
    await page.locator('#personal-login-method').selectOption('subscription');
    await page.locator('#personal-login').click();
    await waitState(value => value.auth.loggedIn && !value.busy, '250ms fixture official login');
    await page.locator('#personal-auth-mark').filter({ hasText: '已登录' }).waitFor();
    const loggedIn = await state();
    assert.equal(JSON.stringify(loggedIn).includes('oauth/authorize'), false);
    assert.equal(JSON.stringify(loggedIn).includes('client_id'), false);
    const loginSpawns = (await diagnostics()).spawns.filter(item => item.args.includes('auth') && item.args.includes('login'));
    assert.equal(loginSpawns.length, 1); assert.ok(loginSpawns[0].args.includes('--claudeai'));
    report.checks.push('real_prepare_and_login_gui_with_synthetic_250ms_subprocess_no_account');

    await app.evaluate(({ dialog }) => { dialog.showOpenDialog = async () => ({ canceled: true, filePaths: [] }); });
    await buttonReady('personal-project'); await page.locator('#personal-project').click();
    await page.locator('#personal-status').filter({ hasText: '已取消选择' }).waitFor();
    assert.equal((await state()).project, null);
    await app.evaluate(({ dialog }, selected) => {
      dialog.showOpenDialog = async (_window, options) => {
        globalThis.__redMagicPersonalAcceptance.diagnostics.lastDialogProperties = options.properties;
        return { canceled: false, filePaths: [selected] };
      };
    }, project);
    await page.locator('#personal-project').click();
    await waitState(value => value.project?.path === project && !value.busy, 'native project selection');
    await page.locator('#personal-stage').filter({ hasText: '可以开始对话' }).waitFor();
    assert.deepEqual((await diagnostics()).lastDialogProperties, ['openDirectory', 'dontAddToRecent']);
    report.checks.push('native_directory_dialog_cancel_and_owned_project_selection');

    await send('hello'); let completed = await reply('测试组件回复：hello');
    const sessionId = completed.sessionId;
    assert.ok(sessionId); assert.equal(completed.messages.filter(item => item.role === 'assistant').length, 1);
    assert.equal(await page.locator('#personal-prompt').inputValue(), '');
    const savedFile = path.join(personalDirectory, 'sessions', sessionId + '.json');
    assert.ok(fs.existsSync(savedFile));
    const saved = JSON.parse(fs.readFileSync(savedFile, 'utf8'));
    assert.equal(saved.messages[0].text, 'hello'); assert.equal(saved.messages[1].text, '测试组件回复：hello');
    if (process.platform !== 'win32') assert.equal(fs.statSync(savedFile).mode & 0o777, 0o600);
    const streams = (await diagnostics()).streamSamples;
    assert.ok(streams.some(item => item.text === '测试组'));
    assert.ok(streams.some(item => item.text === '测试组件回复：hello'));
    report.checks.push('real_stream_protocol_frames_render_once_and_both_sides_persist_locally');

    const hostile = '<img src=x onerror="window.__redMagicInjected=true">\n<script>window.__redMagicInjected=true</script>';
    await send(hostile); await reply('测试组件回复：' + hostile);
    assert.equal(await page.locator('#personal-messages img, #personal-messages script, #personal-messages iframe').count(), 0);
    assert.equal(await page.evaluate(() => window.__redMagicInjected), undefined);
    assert.ok((await page.locator('#personal-messages').innerText()).includes(hostile));
    report.checks.push('untrusted_user_and_assistant_html_render_as_literal_text');

    const writtenFile = path.join(project, 'approved-by-fixture.txt');
    await send('deny'); let approval = await waitState(value => Boolean(value.approval), 'denied tool request');
    await page.locator('#personal-approval').waitFor({ state: 'visible' });
    assert.equal(approval.approval.toolName, 'Write');
    assert.equal(JSON.parse(approval.approval.inputText).file_path, writtenFile);
    assert.equal(await page.evaluate(() => document.activeElement.id), 'personal-approval-heading');
    const deniedId = approval.approval.requestId;
    const extraParameters = await page.evaluate(requestId => window.redMagic.personalApprove({ requestId, allow: true, input: { file_path: '/must-not-write' } }), deniedId);
    assert.equal(extraParameters.ok, false); assert.equal(fs.existsSync(writtenFile), false);
    await page.locator('#personal-deny').click(); await reply('已拒绝测试操作。');
    assert.equal(fs.existsSync(writtenFile), false);
    const stale = await page.evaluate(requestId => window.redMagic.personalApprove({ requestId, allow: true }), deniedId);
    assert.equal(stale.ok, false); assert.equal(fs.existsSync(writtenFile), false);
    report.checks.push('denial_writes_no_project_file_extra_parameters_and_stale_approval_refused');

    await send('approve'); approval = await waitState(value => Boolean(value.approval), 'allowed tool request');
    await page.locator('#personal-approval').waitFor({ state: 'visible' });
    assert.equal(fs.existsSync(writtenFile), false);
    const approvalBox = await page.locator('#personal-approval').boundingBox();
    assert.ok(approvalBox && approvalBox.y >= -1 && approvalBox.y + approvalBox.height <= 851, 'permission card was scrolled into the 850px viewport');
    await capture('Personal-Permission-v4261');
    await page.locator('#personal-allow').click(); await reply('已执行本次允许的测试操作。');
    assert.equal(fs.readFileSync(writtenFile, 'utf8'), 'Approved fixture operation.\n');
    if (process.platform !== 'win32') assert.equal(fs.statSync(writtenFile).mode & 0o777, 0o600);
    report.project_write_sha256 = createHash('sha256').update(fs.readFileSync(writtenFile)).digest('hex');
    const beforeDeny = fs.statSync(writtenFile, { bigint: true });
    await send('deny'); await waitState(value => Boolean(value.approval), 'second denied request');
    await page.locator('#personal-approval').waitFor({ state: 'visible' }); await page.locator('#personal-deny').click();
    await waitState(value => !value.busy && !value.approval, 'second denied result');
    const afterDeny = fs.statSync(writtenFile, { bigint: true });
    assert.equal(afterDeny.mtimeNs, beforeDeny.mtimeNs); assert.equal(afterDeny.size, beforeDeny.size);
    assert.deepEqual(fs.readdirSync(project).sort(), ['README.md', 'approved-by-fixture.txt']);
    report.checks.push('single_approval_executes_original_file_input_and_later_denial_does_not_modify_it');

    await send('wait'); await waitState(value => value.phase === 'running', 'waiting turn');
    await page.locator('#personal-cancel').waitFor({ state: 'visible' });
    assert.equal(await page.locator('#personal-new').isDisabled(), true);
    assert.equal(await page.locator('#personal-send').isDisabled(), true);
    const canceledPid = await waitLiveProcess('cancel actual CLI child');
    await page.locator('#personal-cancel').click(); await waitState(value => !value.busy, 'cancel completes');
    await waitStopped(canceledPid, 'cancel');
    await send('取消后继续'); completed = await reply('测试组件回复：取消后继续');
    assert.equal(completed.sessionId, sessionId);
    assert.ok((await diagnostics()).spawns.some(item => item.args.includes('--resume=' + sessionId)));
    report.checks.push('cancel_stops_actual_subprocess_and_next_message_resumes_saved_session');

    await buttonReady('personal-new'); await page.locator('#personal-new').click();
    await waitState(value => value.sessionId === null && value.messages.length === 0 && !value.busy, 'new session');
    await page.locator('#personal-empty').waitFor({ state: 'visible' });
    await page.locator('.personal-history summary').click();
    await page.locator('#personal-session').selectOption(sessionId); await buttonReady('personal-resume');
    await page.locator('#personal-resume').click();
    await waitState(value => value.sessionId === sessionId && value.messages.length > 0 && !value.busy, 'history restored');
    assert.equal((await diagnostics()).processPid, null, 'resuming history alone does not submit a task');
    await send('历史恢复后继续'); await reply('测试组件回复：历史恢复后继续');
    report.checks.push('new_session_and_gui_history_restore_with_deferred_subprocess_resume');

    await send('malformed'); await waitState(value => value.phase === 'error', 'protocol error surfaced');
    await page.locator('#personal-error').filter({ hasText: '通信数据' }).waitFor();
    await send('错误后恢复'); await reply('测试组件回复：错误后恢复');
    await page.locator('#personal-error').waitFor({ state: 'hidden' });
    await buttonReady('personal-refresh'); await page.locator('#personal-refresh').click();
    await waitState(value => !value.busy && value.statusText === '本机组件和本人登录状态检查通过。', 'manual component/auth recheck');
    await page.locator('#personal-status').filter({ hasText: '本机组件和本人登录状态检查通过。' }).waitFor();
    report.checks.push('protocol_error_visible_and_recoverable_recheck_shows_final_status');

    const beforeTabs = await state();
    await page.locator('#routing-tab').click();
    await page.locator('#routing-count').filter({ hasText: '本次选中 42 条' }).waitFor();
    await page.locator('#routing-policy').fill('Claude-Personal-QA'); await page.locator('#routing-generate').click();
    await page.locator('#routing-stage').filter({ hasText: '已生成配置' }).waitFor();
    assert.ok((await page.locator('#routing-output').inputValue()).includes('DOMAIN-SUFFIX,claude.ai,Claude-Personal-QA'));
    await page.locator('#workspace-tab').click();
    await page.locator('#workspace-url').fill('http://127.0.0.1:17877'); await page.locator('#connect-button').click();
    await page.locator('#status').filter({ hasText: '必须使用 HTTPS' }).waitFor();
    assert.equal(app.windows().length, 1);
    await page.locator('#personal-tab').click();
    assert.equal((await state()).sessionId, beforeTabs.sessionId); assert.deepEqual((await state()).messages, beforeTabs.messages);
    report.checks.push('routing_generation_and_workspace_validation_preserve_personal_session');

    for (const size of [{ width: 1040, height: 850 }, { width: 760, height: 600 }]) {
      await page.setViewportSize(size); await tick(100);
      const layout = await page.evaluate(() => ({ width: innerWidth, height: innerHeight,
        scrollWidth: document.documentElement.scrollWidth, bodyWidth: document.body.scrollWidth }));
      assert.equal(layout.width, size.width); assert.equal(layout.height, size.height);
      assert.ok(layout.scrollWidth <= layout.width && layout.bodyWidth <= layout.width, 'no horizontal overflow at ' + size.width);
      report.layouts.push(layout);
    }
    await page.setViewportSize({ width: 1040, height: 850 });
    await capture('Personal-Completed-v4261');
    report.checks.push('1040x850_and_760x600_layouts_have_no_horizontal_overflow');
    assert.deepEqual(pageErrors, []);

    await send('wait'); await waitState(value => value.phase === 'running', 'busy before actual app exit');
    // The GUI enters running before verification/network selection and spawn.
    // Wait for an actual live child so this checks shutdown, not only intent.
    const activePid = await waitLiveProcess('busy CLI child before app exit');
    const beforeRestart = await state();
    const firstDiagnostics = await diagnostics();
    assert.ok(firstDiagnostics.spawns.every(item => item.shell === false));
    assert.ok(firstDiagnostics.spawns.every(item => !item.args.includes('--dangerously-skip-permissions')));
    assert.ok(firstDiagnostics.spawns.filter(item => item.args.includes('--print')).every(item => item.args.includes('--strict-mcp-config') && item.args.includes('--permission-prompt-tool')));
    report.first_launch_spawns = firstDiagnostics.spawns.map(item => ({ args: item.args, shell: item.shell }));
    await closeAndCheck(activePid, 'quit while task running');
    report.checks.push('production_before_quit_waits_for_runtime_close_and_terminates_real_child');

    await launch();
    await waitState(value => value.runtime.ready && value.auth.loggedIn && value.sessionId === sessionId, 'restart restores state');
    const restored = await state(); assert.deepEqual(restored.messages, beforeRestart.messages);
    assert.equal(restored.project.path, project); assert.equal(restored.approval, null); assert.equal(restored.busy, false);
    assert.equal(await page.locator('#personal-tab').getAttribute('aria-selected'), 'true');
    const routingAfterRestart = await page.evaluate(() => window.redMagic.routingState());
    assert.equal(routingAfterRestart.state.policy, 'Claude-Personal-QA'); assert.equal(routingAfterRestart.state.selectedCount, 42);
    await send('重启后继续'); await reply('测试组件回复：重启后继续');
    const secondDiagnostics = await diagnostics();
    assert.ok(secondDiagnostics.spawns.some(item => item.args.includes('--resume=' + sessionId)));
    assert.equal(secondDiagnostics.spawns.some(item => item.args.includes('login')), false, 'restart does not silently trigger another login');
    report.checks.push('real_app_restart_restores_local_login_project_conversation_routing_and_resume');
    assert.deepEqual(pageErrors, []);
    await closeAndCheck(await waitLiveProcess('completed reply CLI child before app exit'), 'quit after completed reply');
    report.status = 'passed';
  } catch (error) {
    report.status = 'failed'; report.error = String(error.stack || error).slice(0, 12000); process.exitCode = 1;
    if (top) {
      const errors = fs.readdirSync(top).filter(name => /^startup-.*\.txt$/u.test(name));
      report.startup_errors = errors.map(name => fs.readFileSync(path.join(top, name), 'utf8').slice(0, 5000));
    }
    if (page && !page.isClosed()) {
      const file = path.join(screenshotDirectory, 'Personal-Failed-v4261.png');
      try { await page.screenshot({ path: file, fullPage: true, timeout: 5000 }); report.failure_screenshot = file; } catch {}
    }
  } finally {
    if (app) { try { await app.close(); } catch (error) { report.cleanup_error = String(error).slice(0, 2000); } }
    report.page_errors = pageErrors;
    if (top) { try { fs.rmSync(top, { recursive: true, force: true }); } catch (error) { report.cleanup_error = String(error).slice(0, 2000); } }
    fs.mkdirSync(path.dirname(path.resolve(reportPath)), { recursive: true });
    fs.writeFileSync(reportPath, JSON.stringify(report, null, 2) + '\n');
    console.log(JSON.stringify({ status: report.status, checks: report.checks, error: report.error, report: reportPath }));
  }
})();
