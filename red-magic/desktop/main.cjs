'use strict';

const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const { randomUUID } = require('node:crypto');
const { LAUNCHER, workspaceOrigin, sameOriginNavigation, allowedRequest,
  isLauncherSender, securePreferences } = require('./policy.cjs');
const routing = require('./routing.cjs');
const routingStorage = require('./routing_storage.cjs');
const mihomo = require('./mihomo.cjs');
const { PersonalRuntime, PersonalError, PREPARATION_STAGES } = require('./personal_runtime.cjs');
const windowsFs = require('./windows_fs.cjs');

const CSP = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self'; " +
  "base-uri 'none'; form-action 'none'; frame-src 'none'; object-src 'none'; connect-src 'none'";
const ASSETS = new Map([
  ['/', ['welcome.html', 'text/html; charset=utf-8']],
  ['/welcome.js', ['welcome.js', 'text/javascript; charset=utf-8']],
  ['/welcome.css', ['welcome.css', 'text/css; charset=utf-8']],
]);
const OFFICIAL_PROXY_TARGETS = Object.freeze([
  'https://api.anthropic.com/', 'https://claude.ai/',
  'https://console.anthropic.com/', 'https://platform.claude.com/',
]);

function officialProxyEnvironment(results) {
  if (!Array.isArray(results) || results.length !== OFFICIAL_PROXY_TARGETS.length)
    throw new PersonalError('proxy_configuration_invalid', '系统代理配置暂时无法读取，请重新检查。');
  const proxies = results.map(value => {
    if (typeof value !== 'string' || value.length > 4096 || /[\r\n\0]/u.test(value))
      throw new PersonalError('proxy_configuration_invalid', '系统代理配置格式不受支持，请检查代理客户端设置。');
    // A fixed CLI environment cannot reproduce a PAC fallback chain. Select
    // only the OS's first route, never silently fall back to a direct exit.
    const first = value.split(';')[0].trim();
    if (first === 'DIRECT') return null;
    const match = /^(PROXY|HTTPS) ((?:\[[0-9a-fA-F:]+\]|[A-Za-z0-9.-]+)):(\d{1,5})$/u.exec(first);
    if (!match || Number(match[3]) < 1 || Number(match[3]) > 65535)
      throw new PersonalError('proxy_configuration_unsupported', '当前系统代理不是官方组件支持的 HTTP/HTTPS 代理。请在代理客户端使用 HTTP/Mixed 端口或已配置的 TUN，再点击重新检查。');
    let proxy;
    try { proxy = new URL((match[1] === 'HTTPS' ? 'https://' : 'http://') + match[2] + ':' + Number(match[3])); }
    catch { throw new PersonalError('proxy_configuration_invalid', '系统代理地址无法使用，请检查代理客户端设置。'); }
    return proxy.origin;
  });
  if (proxies.some(value => value !== proxies[0]))
    throw new PersonalError('proxy_configuration_inconsistent', '系统对 Claude 登录与 API 使用了不同代理规则。请为这些域名设置同一 HTTP/HTTPS 代理，或使用已配置的 TUN，再重新检查。');
  return proxies[0] === null ? { source: 'direct', env: {} } :
    { source: 'system', env: { HTTP_PROXY: proxies[0], HTTPS_PROXY: proxies[0],
      http_proxy: proxies[0], https_proxy: proxies[0] } };
}

async function resolveOfficialProxyEnvironment(componentSession, signal) {
  // An explicitly inherited CLI proxy retains precedence over automatic OS
  // discovery. Its credentials, if any, are never returned to the renderer.
  if (['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy'].some(key => process.env[key]))
    return { source: 'environment', env: {} };
  return new Promise((resolve, reject) => {
    let finished = false;
    const finish = (error, value) => {
      if (finished) return; finished = true;
      clearTimeout(timer); signal?.removeEventListener('abort', canceled);
      error ? reject(error) : resolve(value);
    };
    const canceled = () => finish(new PersonalError('operation_canceled', '已取消当前操作。'));
    const timer = setTimeout(() => finish(new PersonalError('proxy_configuration_timeout',
      '读取系统代理配置超时。请检查代理客户端或系统代理设置，再重新检查。')), 8000);
    if (signal?.aborted) return canceled();
    signal?.addEventListener('abort', canceled, { once: true });
    Promise.all(OFFICIAL_PROXY_TARGETS.map(url => componentSession.resolveProxy(url)))
      .then(results => finish(null, officialProxyEnvironment(results)))
      .catch(error => finish(error instanceof PersonalError ? error :
        new PersonalError('proxy_configuration_invalid', '系统代理配置暂时无法读取，请重新检查。')));
  });
}

// A diagnostic copy is assembled in the main process from a small allowlist.
// Never copy the whole runtime state: it also contains projects and messages.
const DIAGNOSTIC_CODES = new Set([
  'application_receipt_invalid', 'approval_stale', 'auth_isolation_invalid', 'auth_status_invalid',
  'binary_checksum_invalid', 'binary_properties_invalid', 'candidate_cache_limit', 'component_exited',
  'component_missing', 'component_output_limit', 'component_protocol_unsupported', 'component_spawn_failed',
  'component_timeout', 'component_version_mismatch', 'download_checksum_invalid', 'download_failed',
  'download_limit', 'download_limit_invalid', 'download_response_invalid', 'download_size_invalid',
  'download_timeout', 'download_url_invalid', 'gpg_missing', 'login_incomplete', 'login_link_unavailable',
  'login_method_invalid', 'login_required', 'mac_signature_invalid', 'macos_too_old', 'manifest_invalid',
  'manifest_receipt_mismatch', 'manifest_signature_invalid', 'operation_canceled', 'permission_request_invalid',
  'personal_busy', 'personal_closed', 'personal_in_use', 'personal_lock_changed', 'personal_lock_invalid',
  'personal_unavailable', 'platform_unsupported', 'preparation_stage_invalid', 'profile_override_detected',
  'project_invalid', 'project_required', 'project_unsafe', 'prompt_invalid', 'protocol_control_failed',
  'protocol_invalid', 'protocol_limit', 'protocol_stderr_limit', 'protocol_timeout', 'proxy_configuration_invalid',
  'proxy_configuration_inconsistent', 'proxy_configuration_timeout', 'proxy_configuration_unsupported',
  'release_too_old', 'release_version_invalid', 'session_contract_changed', 'session_count_limit',
  'session_exited', 'session_invalid', 'session_limit', 'session_unknown', 'settings_invalid',
  'settings_override_detected', 'signing_key_invalid', 'state_invalid', 'state_root_invalid',
  'windows_signature_contract', 'windows_signature_invalid', 'windows_verifier_missing',
  'local_storage_validation_failed', 'local_system_error', 'internal_type_error', 'internal_range_error',
  'internal_data_error', 'unexpected_operation_error',
]);
const DIAGNOSTIC_SYSTEM_CODES = new Set(['EACCES', 'EPERM', 'ENOENT', 'ENOTDIR', 'EISDIR', 'EEXIST', 'ENOTEMPTY',
  'EBUSY', 'EXDEV', 'EIO', 'EROFS', 'ENOSPC', 'EDQUOT', 'EMFILE', 'ENFILE', 'EINVAL', 'EAGAIN', 'ENAMETOOLONG']);
function personalDiagnosticReport(state, desktopVersion) {
  const version = value => typeof value === 'string' && /^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}$/u.test(value) ? value : null;
  const stage = value => typeof value === 'string' && Object.hasOwn(PREPARATION_STAGES, value) ? value : null;
  const at = value => typeof value === 'string' && /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/u.test(value) &&
    Number.isFinite(Date.parse(value)) && new Date(value).toISOString() === value ? value : null;
  const duration = value => Number.isSafeInteger(value) && value >= 0 ? value : null;
  const status = value => ['running', 'completed', 'failed', 'canceled'].includes(value) ? value : null;
  const diagnostic = state?.diagnostic, runtime = state?.runtime, timing = state?.preparation;
  const preparation = timing?.schema === 1 && timing.operation === 'prepare' && status(timing.status) && Array.isArray(timing.stages) ? {
    operation: 'prepare', status: status(timing.status), startedAt: at(timing.startedAt), finishedAt: at(timing.finishedAt),
    durationMs: duration(timing.durationMs), truncated: timing.truncated === true || timing.stages.length > 64,
    stages: timing.stages.slice(-64).filter(item => item && stage(item.stage)).map(item => ({
      stage: stage(item.stage), status: status(item.status), durationMs: duration(item.durationMs),
      startedAt: at(item.startedAt), finishedAt: at(item.finishedAt),
    })),
  } : null;
  return {
    schema: 1, product: 'Red Magic', desktopVersion: version(desktopVersion),
    scope: 'personal_runtime_diagnostics', containsConversationBackup: false,
    platform: process.platform, architecture: process.arch,
    generatedAt: new Date().toISOString(),
    phase: ['idle', 'preparing', 'login', 'running', 'waiting_permission', 'canceling', 'error'].includes(state?.phase) ? state.phase : null,
    component: { version: version(runtime?.version), availableVersion: version(runtime?.availableVersion),
      ready: runtime?.ready === true, verified: runtime?.verified === true,
      candidateCached: runtime?.candidateCached === true, stage: stage(runtime?.preparationStage) },
    preparation,
    failure: diagnostic ? { stage: stage(diagnostic.stage), code: DIAGNOSTIC_CODES.has(diagnostic.code) ? diagnostic.code : 'unrecognized_error_code',
      systemCode: DIAGNOSTIC_SYSTEM_CODES.has(diagnostic.systemCode) ? diagnostic.systemCode : null,
      at: at(diagnostic.at),
      cachedCandidateAvailable: diagnostic.cachedCandidateAvailable === true,
      cacheStatus: ['none', 'verified', 'recheck_required'].includes(diagnostic.cacheStatus) ? diagnostic.cacheStatus : 'none' } : null,
  };
}
function hasPersonalDiagnostics(state) {
  return Boolean(state?.diagnostic || state?.preparation?.operation === 'prepare');
}
function savePersonalDiagnostic(filename, report) {
  if (typeof filename !== 'string' || !path.isAbsolute(filename) || filename.length > 32760 ||
      /[\x00-\x1f]/u.test(filename) || !/\.json$/iu.test(filename))
    throw new PersonalError('diagnostic_export_target_invalid', '请选择一个新的 JSON 诊断文件名。');
  let fd, identity;
  try {
    fd = fs.openSync(filename, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    identity = fs.fstatSync(fd);
    fs.writeFileSync(fd, JSON.stringify(report, null, 2) + '\n', 'utf8'); fs.fsyncSync(fd);
  } catch (error) {
    // An incomplete file is removed only if this action still owns its identity.
    if (identity) { try { const current = fs.lstatSync(filename);
      if (current.isFile() && current.dev === identity.dev && current.ino === identity.ino) fs.unlinkSync(filename);
    } catch {} }
    throw new PersonalError('diagnostic_export_failed', error?.code === 'EEXIST' ?
      '该文件已存在。请选择新的 JSON 文件名，原文件没有被替换。' : '诊断文件未保存，请选择可写的位置后重试。');
  } finally { if (fd !== undefined) fs.closeSync(fd); }
}

function lockContents(contents, permits) {
  contents.setWindowOpenHandler(() => ({ action: 'deny' }));
  contents.on('will-attach-webview', event => event.preventDefault());
  for (const name of ['will-navigate', 'will-redirect', 'will-frame-navigate']) {
    contents.on(name, (event, legacyUrl) => {
      const url = event.url || legacyUrl;
      if (!permits(url)) event.preventDefault();
    });
  }
}

function lockSession(ses, permits) {
  ses.setPermissionCheckHandler(() => false);
  ses.setPermissionRequestHandler((_webContents, _permission, callback) => callback(false));
  ses.setDevicePermissionHandler(() => false);
  ses.webRequest.onBeforeRequest((details, callback) => callback({ cancel: !permits(details.url) }));
  // Downloads require the browser/administrator workflow, not a native file write bridge.
  ses.on('will-download', event => event.preventDefault());
}

function assetResponse(request) {
  try {
    const url = new URL(request.url);
    const item = ASSETS.get(url.pathname);
    if (request.method !== 'GET' || url.protocol !== 'redmagic:' ||
        url.host !== 'launcher' || url.username || url.password || url.search || url.hash || !item) {
      return new Response('Not found', { status: 404 });
    }
    return new Response(fs.readFileSync(path.join(__dirname, item[0])), {
      headers: { 'Content-Type': item[1], 'Content-Security-Policy': CSP,
        'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff' },
    });
  } catch { return new Response('Not found', { status: 404 }); }
}

async function start(electron, options = {}) {
  const { app, BrowserWindow, session, protocol, ipcMain, Menu, dialog, clipboard, shell } = electron;
  const allowLoopback = options.allowLoopback ?? process.argv.includes('--red-magic-allow-loopback');
  let launcher, workspace, connecting = false, disconnecting = false, cleanupFailed = false, quitting = false;
  const appData = app.getPath('appData');
  if (!options.routingDirectory && !fs.existsSync(appData)) fs.mkdirSync(appData, { mode: 0o700 });
  const routingDirectory = options.routingDirectory || path.join(appData, 'RedMagicRouting');
  const routingState = routing.controller(undefined, { store: routingStorage.store(routingDirectory) });
  const localProxy = mihomo.manager(routingDirectory);
  // This controller and all test substitutions belong to the main process.
  // Neither a workspace page nor the local renderer can choose an executable,
  // environment, shell command, credential location, or native project path.
  let personal, personalClosing, personalClosed = false;
  function personalController() {
    if (!personal) {
      if (options.personalRuntime) personal = options.personalRuntime;
      else {
        // Chromium's network stack follows the OS proxy configuration. This
        // isolated in-memory session never shares workspace cookies or storage.
        const componentSession = session.fromPartition('red-magic-components-' + randomUUID(), { cache: false });
        lockSession(componentSession, value => {
          try {
            const url = new URL(value);
            return url.protocol === 'https:' && url.host === 'downloads.claude.ai' &&
              !url.username && !url.password && !url.search && !url.hash;
          } catch { return false; }
        });
        personal = new PersonalRuntime({
          stateRoot: options.personalDirectory || path.join(appData, 'RedMagicPersonal'),
          openExternal: url => shell.openExternal(url),
          fetchOfficial: (url, fetchOptions) => componentSession.fetch(url, fetchOptions),
          resolveProxyEnvironment: ({ signal } = {}) => resolveOfficialProxyEnvironment(componentSession, signal),
          verifyWindowsBinary: (file, expectedSha256, verifyOptions) => windowsFs.verifyBinary(file, expectedSha256, verifyOptions),
        });
      }
    }
    return personal;
  }
  let routingDialogOpen = false;
  const temporaryProfile = process.platform === 'win32' ? routingStorage.sessionDirectory(routingDirectory) :
    fs.mkdtempSync(path.join(os.tmpdir(), 'red-magic-desktop-'));
  if (process.platform !== 'win32') fs.chmodSync(temporaryProfile, 0o700);
  app.setName('Red Magic');
  app.setPath('userData', temporaryProfile);
  app.setPath('sessionData', temporaryProfile);
  app.enableSandbox();
  protocol.registerSchemesAsPrivileged([
    { scheme: 'redmagic', privileges: { standard: true, secure: true, supportFetchAPI: true } },
  ]);
  app.on('certificate-error', (event, _contents, _url, _error, _certificate, callback) => {
    event.preventDefault(); callback(false);
  });
  app.on('login', event => event.preventDefault());
  app.on('before-quit', event => {
    quitting = true;
    if (personal && !personalClosed) {
      if (event && typeof event.preventDefault === 'function') {
        event.preventDefault();
        if (!personalClosing) personalClosing = Promise.resolve().then(() => personal.close())
          .catch(() => {}).finally(() => { personalClosed = true; app.quit(); });
      } else {
        // The unit-test facade emits no Electron cancellation event.
        try { Promise.resolve(personal.close()).catch(() => {}); } catch { /* Exit already requested. */ }
      }
    }
  });
  app.on('will-quit', () => {
    try { fs.rmSync(temporaryProfile, { recursive: true, force: true }); } catch { /* OS may hold cache files. */ }
  });
  await app.whenReady();

  async function clearSession(ses) {
    // No persist: partition is used. In-memory cookies/storage are additionally cleared on disconnect.
    const results = await Promise.allSettled([
      () => ses.clearStorageData(), () => ses.clearCache(), () => ses.closeAllConnections(),
    ].map(action => Promise.resolve().then(action)));
    return results.every(result => result.status === 'fulfilled');
  }
  function disconnect() {
    if (workspace && !workspace.isDestroyed()) workspace.close();
  }
  function menu() {
    Menu.setApplicationMenu(Menu.buildFromTemplate([
      { label: 'Red Magic', submenu: [
        { label: '打开 Red Magic 主界面', accelerator: 'CmdOrCtrl+Shift+H', click: () => { if (launcher && !launcher.isDestroyed()) launcher.show(); } },
        { label: '断开工作区', accelerator: 'CmdOrCtrl+Shift+D', click: disconnect },
        { type: 'separator' }, { role: 'quit', label: '退出 Red Magic' },
      ] },
      { label: '编辑', submenu: [{ role: 'undo' }, { role: 'redo' }, { type: 'separator' },
        { role: 'cut' }, { role: 'copy' }, { role: 'paste' }, { role: 'selectAll' }] },
      { label: '查看', submenu: [{ role: 'resetZoom', label: '实际大小' },
        { role: 'zoomIn', label: '放大' }, { role: 'zoomOut', label: '缩小' }] },
    ]));
  }

  const localSession = session.fromPartition('red-magic-launcher-' + randomUUID(), { cache: false });
  localSession.protocol.handle('redmagic', assetResponse);
  lockSession(localSession, value => {
    try { const url = new URL(value); return url.protocol === 'redmagic:' && url.host === 'launcher' && ASSETS.has(url.pathname) && !url.search; }
    catch { return false; }
  });
  launcher = new BrowserWindow({ width: 1040, height: 850, minWidth: 760, minHeight: 600,
    title: 'Red Magic', backgroundColor: '#0e1422', show: false,
    webPreferences: securePreferences(localSession, path.join(__dirname, 'preload.cjs')) });
  lockContents(launcher.webContents, value => value === LAUNCHER);
  launcher.on('closed', () => { launcher = null; if (!quitting) app.quit(); });
  launcher.once('ready-to-show', () => launcher.show());

  ipcMain.handle('redmagic:policy', event => {
    if (!isLauncherSender(event, launcher)) throw new Error('拒绝不受信任的页面。');
    return { allowLoopback, version: app.getVersion() };
  });
  function trustedRouting(event) {
    if (!isLauncherSender(event, launcher)) throw new Error('拒绝不受信任的页面。');
  }
  async function personalFailure(error) {
    let state = null;
    try { state = await personalController().status(); } catch { /* Initialization itself may be blocked. */ }
    return { ok: false, state, message: typeof PersonalError === 'function' && error instanceof PersonalError
      ? error.message : '个人模式操作未完成。请检查当前状态后重试。' };
  }
  function personalPayload(value, keys) {
    if (!value || typeof value !== 'object' || Array.isArray(value) ||
        Object.keys(value).sort().join() !== [...keys].sort().join()) {
      throw new Error('Unsupported personal mode arguments.');
    }
  }
  for (const [channel, method] of Object.entries({
    state: 'status', refresh: 'refresh', prepare: 'prepare', 'open-login': 'openLogin',
    cancel: 'cancel', 'new-session': 'newSession',
  })) {
    ipcMain.handle('redmagic:personal-' + channel, async (event, ...args) => {
      trustedRouting(event);
      try {
        if (args.length) throw new Error('Unsupported personal mode arguments.');
        return { ok: true, state: await personalController()[method]() };
      } catch (error) { return personalFailure(error); }
    });
  }
  for (const [channel, keys] of Object.entries({ login: ['method'], send: ['text'],
    approve: ['requestId', 'allow'], resume: ['sessionId'] })) {
    ipcMain.handle('redmagic:personal-' + channel, async (event, value, ...extra) => {
      trustedRouting(event);
      try {
        if (extra.length) throw new Error('Unsupported personal mode arguments.');
        personalPayload(value, keys);
        return { ok: true, state: await personalController()[channel](value) };
      } catch (error) { return personalFailure(error); }
    });
  }
  ipcMain.handle('redmagic:personal-copy-diagnostics', async (event, ...args) => {
    trustedRouting(event);
    try {
      if (args.length) throw new Error('Unsupported personal mode arguments.');
      const state = await personalController().status();
      trustedRouting(event);
      if (!hasPersonalDiagnostics(state)) return { ok: false, state, message: '当前没有可复制的准备记录或错误诊断。' };
      await clipboard.writeText(JSON.stringify(personalDiagnosticReport(state, app.getVersion()), null, 2));
      return { ok: true, state, copied: true, message: '诊断信息已复制，可以发给开发人员检查。' };
    } catch (error) { return personalFailure(error); }
  });
  ipcMain.handle('redmagic:personal-export-diagnostics', async (event, ...args) => {
    trustedRouting(event);
    let ownsDialog = false;
    try {
      if (args.length) throw new Error('Unsupported personal mode arguments.');
      const state = await personalController().status();
      trustedRouting(event);
      if (!hasPersonalDiagnostics(state)) return { ok: false, state, message: '当前没有可导出的准备记录或错误诊断。' };
      if (routingDialogOpen) return { ok: false, state, message: '请先完成当前文件选择。' };
      // Capture a fixed, sanitized report before opening the native save dialog.
      const report = personalDiagnosticReport(state, app.getVersion());
      routingDialogOpen = true; ownsDialog = true;
      const result = await dialog.showSaveDialog(launcher, { title: '导出个人模式诊断 JSON',
        buttonLabel: '保存诊断', defaultPath: 'Red-Magic-Personal-Diagnostics.json',
        filters: [{ name: 'JSON 诊断报告', extensions: ['json'] }], properties: ['dontAddToRecent'] });
      trustedRouting(event);
      if (result.canceled) return { ok: true, canceled: true, state, message: '已取消导出诊断。' };
      savePersonalDiagnostic(result.filePath, report);
      return { ok: true, state, exported: true, message: '诊断 JSON 已保存，可以交给管理员或开发人员检查。' };
    } catch (error) { return personalFailure(error); }
    finally { if (ownsDialog) routingDialogOpen = false; }
  });
  ipcMain.handle('redmagic:personal-choose-project', async (event, ...args) => {
    trustedRouting(event);
    let ownsDialog = false;
    try {
      if (args.length) throw new Error('Unsupported personal mode arguments.');
      const controller = personalController(), state = await controller.status();
      if (routingDialogOpen) return { ok: false, state, message: '请先完成当前文件选择。' };
      if (state.busy) return { ok: false, state, message: '请先结束当前操作，再选择项目。' };
      routingDialogOpen = true; ownsDialog = true;
      const result = await dialog.showOpenDialog(launcher, { title: '选择个人模式使用的项目文件夹',
        buttonLabel: '使用此项目', properties: ['openDirectory', 'dontAddToRecent'] });
      trustedRouting(event);
      if (result.canceled) return { ok: true, canceled: true, state: await controller.status() };
      if (!Array.isArray(result.filePaths) || result.filePaths.length !== 1)
        throw new Error('Invalid native project selection.');
      return { ok: true, state: await controller.selectProject(result.filePaths[0]) };
    } catch (error) { return personalFailure(error); }
    finally { if (ownsDialog) routingDialogOpen = false; }
  });
  function revisionOnly(value) {
    if (!value || Object.keys(value).join() !== 'revision') throw new routing.RoutingError('操作参数不受支持。');
    routingState.check(value.revision);
  }
  function routingError(error) {
    // Rule validation errors are static text, never echo file contents/paths.
    const message = error instanceof routing.RoutingError ? error.message :
      '操作未完成。请选择新的普通规则片段文件；已有代理配置不会被覆盖。';
    return { ok: false, message, state: routingState.snapshot() };
  }
  ipcMain.handle('redmagic:routing-state', event => { trustedRouting(event); return { ok: true, state: routingState.snapshot() }; });
  ipcMain.handle('redmagic:routing-generate', (event, value) => {
    trustedRouting(event);
    try { const state = routingState.generate(value); localProxy.invalidate(); return { ok: true, state }; } catch (error) { return routingError(error); }
  });
  for (const action of ['reset', 'undo']) {
    ipcMain.handle('redmagic:routing-' + action, (event, value) => {
      trustedRouting(event);
      try { revisionOnly(value); const state = routingState[action](value.revision); localProxy.invalidate(); return { ok: true, state }; }
      catch (error) { return routingError(error); }
    });
  }
  ipcMain.handle('redmagic:routing-import', async (event, value) => {
    trustedRouting(event);
    if (routingDialogOpen) return { ok: false, message: '请先完成当前文件选择。', state: routingState.snapshot() };
    try {
      revisionOnly(value); routingDialogOpen = true;
      const result = await dialog.showOpenDialog(launcher, { title: '导入独立规则片段（不导入节点或凭据）',
        properties: ['openFile'], filters: [{ name: '规则片段', extensions: ['yaml', 'yml', 'conf', 'list', 'txt'] }] });
      trustedRouting(event); revisionOnly(value);
      if (result.canceled) return { ok: true, canceled: true, state: routingState.snapshot() };
      if (!Array.isArray(result.filePaths) || result.filePaths.length !== 1) throw new routing.RoutingError('一次只导入一个规则片段。');
      const parsed = routing.readFragment(result.filePaths[0]);
      const state = routingState.imported(parsed, value.revision); localProxy.invalidate(); return { ok: true, state };
    } catch (error) { trustedRouting(event); return routingError(error); }
    finally { routingDialogOpen = false; }
  });
  ipcMain.handle('redmagic:routing-copy', async (event, value) => {
    trustedRouting(event);
    try { const content = routingState.output(value); await clipboard.writeText(content); return { ok: true, copied: true }; }
    catch (error) { return routingError(error); }
  });
  ipcMain.handle('redmagic:routing-export', async (event, value) => {
    trustedRouting(event);
    if (routingDialogOpen) return { ok: false, message: '请先完成当前文件选择。', state: routingState.snapshot() };
    try {
      const content = routingState.output(value); routingDialogOpen = true;
      const result = await dialog.showSaveDialog(launcher, { title: '保存新的 Claude 规则片段（不覆盖已有配置）',
        defaultPath: value.format === 'mihomo' ? 'Red-Magic-Claude.mihomo.yaml' : 'Red-Magic-Claude.shadowrocket.conf',
        filters: [{ name: '独立规则片段', extensions: value.format === 'mihomo' ? ['yaml', 'yml'] : ['conf', 'list', 'txt'] }] });
      trustedRouting(event);
      if (routingState.output(value) !== content) throw new routing.RoutingError('配置预览已变化，请重新导出。');
      if (result.canceled) return { ok: true, canceled: true };
      routing.saveFragment(result.filePath, content, value.format);
      return { ok: true, exported: true, runtime_verified: false };
    } catch (error) { trustedRouting(event); return routingError(error); }
    finally { routingDialogOpen = false; }
  });
  function proxyError(error) {
    return { ok: false, message: error instanceof routing.RoutingError ? error.message :
      '本机代理操作未完成。请检查所选配置及本机控制器，再查询已有事务结果。', proxy: localProxy.status() };
  }
  function connectionOnly(value) {
    if (!value || Object.keys(value).sort().join() !== 'controller,secret') throw new routing.RoutingError('控制器连接参数不受支持。');
    mihomo.endpoint(value.controller);
  }
  ipcMain.handle('redmagic:proxy-state', event => { trustedRouting(event); return { ok: true, proxy: localProxy.status() }; });
  ipcMain.handle('redmagic:proxy-preview', async (event, value) => {
    trustedRouting(event);
    if (routingDialogOpen) return proxyError(new routing.RoutingError('请先完成当前本机对话框。'));
    try {
      if (!value || Object.keys(value).sort().join() !== 'controller,revision,secret') throw new routing.RoutingError('代理预览参数不受支持。');
      routingState.check(value.revision); mihomo.endpoint(value.controller); routingDialogOpen = true;
      const result = await dialog.showOpenDialog(launcher, { title: '选择当前 Mihomo 正在使用的活动配置', properties: ['openFile'],
        filters: [{ name: 'Mihomo 活动配置', extensions: ['yaml', 'yml', 'json'] }] });
      trustedRouting(event); routingState.check(value.revision);
      if (result.canceled) return { ok: true, canceled: true, proxy: localProxy.status() };
      if (!Array.isArray(result.filePaths) || result.filePaths.length !== 1) throw new routing.RoutingError('请选择一个活动配置文件。');
      const proxy = await localProxy.preview(result.filePaths[0], routingState.snapshot(), { controller: value.controller, secret: value.secret });
      trustedRouting(event); routingState.check(value.revision);
      return { ok: true, proxy };
    } catch (error) { localProxy.invalidate(); return proxyError(error); }
    finally { routingDialogOpen = false; }
  });
  ipcMain.handle('redmagic:proxy-apply', async (event, value) => {
    trustedRouting(event);
    if (routingDialogOpen) return proxyError(new routing.RoutingError('请先完成当前本机对话框。'));
    try {
      if (!value || Object.keys(value).sort().join() !== 'id,revision' || typeof value.id !== 'string') throw new routing.RoutingError('代理应用参数不受支持。');
      routingState.check(value.revision);
      const preview = localProxy.status().pendingPreview;
      if (!preview || preview.id !== value.id) throw new routing.RoutingError('代理预览已失效，请重新预览。');
      routingDialogOpen = true;
      const confirmation = await dialog.showMessageBox(launcher, { type: 'question', title: '应用 Claude 分流',
        message: '修改所选活动配置并重载本机 Mihomo？',
        detail: `配置：${preview.configFile}\n控制器：${preview.controller}\n${preview.count} 条规则 → ${preview.policy}\n原配置会保存为本用户的私有备份。应用后核对内核规则；未通过则尝试恢复。`,
        buttons: ['取消', '应用并重载'], defaultId: 0, cancelId: 0, noLink: true });
      trustedRouting(event); routingState.check(value.revision);
      if (confirmation.response !== 1) return { ok: true, canceled: true, proxy: localProxy.status() };
      return { ok: true, proxy: await localProxy.apply(value.id, value.revision, () => { trustedRouting(event); routingState.check(value.revision); }) };
    } catch (error) { return proxyError(error); }
    finally { routingDialogOpen = false; }
  });
  for (const action of ['query', 'observe', 'restore']) {
    ipcMain.handle('redmagic:proxy-' + action, async (event, value) => {
      trustedRouting(event);
      let ownsDialog = false;
      try {
        connectionOnly(value);
        if (action === 'restore') {
          if (routingDialogOpen) throw new routing.RoutingError('请先完成当前本机对话框。');
          routingDialogOpen = true; ownsDialog = true;
          const reply = await dialog.showMessageBox(launcher, { type: 'question', title: '恢复代理原配置',
            message: '恢复最近一次应用前的配置并核对内核？', detail: '仅操作原事务记录中的同一文件和同一本机控制器。',
            buttons: ['取消', '恢复原配置'], defaultId: 0, cancelId: 0, noLink: true });
          trustedRouting(event);
          if (reply.response !== 1) return { ok: true, canceled: true, proxy: localProxy.status() };
        }
        return { ok: true, proxy: await localProxy[action](value) };
      } catch (error) { return proxyError(error); }
      finally { if (ownsDialog) routingDialogOpen = false; }
    });
  }
  ipcMain.handle('redmagic:connect', async (event, value) => {
    if (!isLauncherSender(event, launcher)) throw new Error('拒绝不受信任的页面。');
    if (cleanupFailed) return { ok: false, message: '会话清理未能确认。请退出 Red Magic 后重新打开，再连接工作区。' };
    if (connecting || workspace || disconnecting) return { ok: false, message: '当前工作区尚未关闭，或正在清理本次会话。' };
    let origin;
    try { origin = workspaceOrigin(value, allowLoopback); }
    catch (error) { return { ok: false, message: error.message }; }
    connecting = true;
    const remoteSession = session.fromPartition('red-magic-workspace-' + randomUUID(), { cache: false });
    lockSession(remoteSession, value => allowedRequest(value, origin));
    const current = new BrowserWindow({ width: 1320, height: 900, minWidth: 800, minHeight: 560,
      title: 'Red Magic — ' + new URL(origin).host, show: false,
      webPreferences: securePreferences(remoteSession) });
    workspace = current;
    lockContents(current.webContents, value => sameOriginNavigation(value, origin));
    current.on('page-title-updated', event => event.preventDefault());
    current.on('closed', async () => {
      disconnecting = true;
      if (workspace === current) workspace = null;
      const cleared = await clearSession(remoteSession);
      cleanupFailed = cleanupFailed || !cleared;
      disconnecting = false;
      if (!quitting && !workspace && !connecting && launcher && !launcher.isDestroyed()) launcher.show();
      if (!cleared && !quitting && launcher && !launcher.isDestroyed()) {
        await dialog.showMessageBox(launcher, { type: 'warning', title: 'Red Magic',
          message: '工作区已断开，但会话清理结果未能确认。',
          detail: '请退出 Red Magic 后重新打开。当前客户端将暂停新连接。', buttons: ['知道了'] });
      }
    });
    current.webContents.on('render-process-gone', () => {
      if (!current.isDestroyed()) current.close();
    });
    try {
      await current.loadURL(origin + '/');
      if (!current.isDestroyed()) { current.show(); launcher.hide(); }
      return { ok: true, origin };
    } catch {
      if (!current.isDestroyed()) current.close();
      return { ok: false, message: '工作区未能打开。请核对 HTTPS 地址、证书和服务状态，再重新连接。' };
    } finally { connecting = false; }
  });
  menu();
  await launcher.loadURL(LAUNCHER);
  app.on('activate', () => {
    const visible = workspace || launcher;
    if (visible && !visible.isDestroyed()) visible.show();
  });
  return { disconnect, getLauncher: () => launcher, getWorkspace: () => workspace,
    getTemporaryProfile: () => temporaryProfile, getRoutingDirectory: () => routingDirectory, clearSession };
}

if (require.main === module) {
  start(require('electron')).catch(() => {
    const { app, dialog } = require('electron');
    dialog.showErrorBox('Red Magic', 'Red Magic 未能启动。请确认安装包完整，并重新安装当前平台对应的版本。');
    app.quit();
  });
}
module.exports = { start, lockContents, lockSession, assetResponse, officialProxyEnvironment, personalDiagnosticReport };
