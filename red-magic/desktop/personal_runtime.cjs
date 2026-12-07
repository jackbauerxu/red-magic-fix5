'use strict';
// Local-only controller for an unmodified, verified official Claude Code binary.
// No renderer-selected executables, shell commands, environment, OAuth exchange,
// credential-file reads, token copying, or remote-workspace native bridge.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const https = require('node:https');
const { spawn } = require('node:child_process');
const { createHash, randomUUID } = require('node:crypto');
const { StringDecoder } = require('node:string_decoder');
const { performance } = require('node:perf_hooks');
const storage = require('./routing_storage.cjs');
const { RoutingError } = require('./routing.cjs');
const windows = require('./windows_fs.cjs');

const RELEASE_ROOT = 'https://downloads.claude.ai/claude-code-releases';
const KEY_URL = 'https://downloads.claude.ai/keys/claude-code.asc';
const FINGERPRINT = '31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE';
const MIN_VERSION = [2, 1, 268];
const MAX_BINARY = 1024 * 1024 * 1024;
const MAX_METADATA = 1024 * 1024;
const MAX_FRAME = 4 * 1024 * 1024;
const MAX_SESSION = 2 * 1024 * 1024;
const MAX_PROMPT = 128 * 1024;
const MAX_PREPARATION_STEPS = 64;
const UUID = /^[a-f0-9]{8}-[a-f0-9]{4}-[1-5][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/iu;
const HASH = /^[a-f0-9]{64}$/u;
const PRIVATE_DEPS = Symbol('personal-runtime-test-dependencies');
const BUSY = new Set(['preparing', 'login', 'running', 'waiting_permission', 'canceling']);
const AUTH_METHODS = new Set(['none', 'claude.ai', 'oauth_token', 'api_key', 'api_key_helper', 'third_party']);
const PROXY_KEYS = new Set(['HTTP_PROXY', 'HTTPS_PROXY', 'http_proxy', 'https_proxy']);
const PREPARATION_STAGES = Object.freeze({
  latest_metadata: '检查最新版本', release_manifest: '读取发布清单', cache_search: '检查已下载缓存',
  cache_verification: '重新验证已下载组件', download: '下载官方组件', signature_verification: '验证官方组件签名',
  candidate_commit: '保存已验证组件', configuration_check: '检查隔离配置', version_check: '检查组件版本',
  capability_check: '检查组件功能', protocol_initialize: '检查通信协议', auth_status: '检查官方登录状态',
  application_record: '保存安装记录', ready: '准备完成', runtime_operation: '个人模式操作',
});
const PUBLIC_SYSTEM_CODES = new Set(['EACCES', 'EPERM', 'ENOENT', 'ENOTDIR', 'EISDIR', 'EEXIST', 'ENOTEMPTY',
  'EBUSY', 'EXDEV', 'EIO', 'EROFS', 'ENOSPC', 'EDQUOT', 'EMFILE', 'ENFILE', 'EINVAL', 'EAGAIN', 'ENAMETOOLONG']);
const SETTINGS = {
  disableAllHooks: true,
  enabledPlugins: { 'telegram@claude-plugins-official': false, 'discord@claude-plugins-official': false },
  permissions: { defaultMode: 'default', disableBypassPermissionsMode: 'disable' },
};

class PersonalError extends Error {
  constructor(code, message) { super(message); this.name = 'PersonalError'; this.code = code; }
}
function fail(code, message) { throw new PersonalError(code, message); }
function publicSystemCode(error) {
  return PUBLIC_SYSTEM_CODES.has(error?.systemCode) ? error.systemCode : PUBLIC_SYSTEM_CODES.has(error?.code) ? error.code : null;
}
function componentSpawnFailure(error) {
  const failure = new PersonalError('component_spawn_failed', '无法启动本机官方组件。');
  failure.systemCode = publicSystemCode(error); return failure;
}
function publicFailure(error, stage) {
  const systemCode = publicSystemCode(error);
  if (error instanceof PersonalError && /^[a-z][a-z0-9_]{0,63}$/u.test(error.code || '')) {
    return { code: error.code, systemCode, message: text(error.message, 1024) };
  }
  if (error instanceof RoutingError) return { code: 'local_storage_validation_failed', systemCode,
    message: '本机组件或配置目录的权限、文件类型或完整性检查没有通过。请关闭其他 Red Magic 实例后重试，并保留诊断信息。' };
  if (systemCode) {
    const message = ['ENOSPC', 'EDQUOT'].includes(systemCode) ? '本机可用空间或磁盘配额不足，请释放空间后重试。' :
      ['EACCES', 'EPERM', 'EROFS'].includes(systemCode) ? '系统拒绝访问或写入个人组件目录，请检查当前用户权限及安全软件后重试。' :
      ['EEXIST', 'ENOTEMPTY', 'EBUSY'].includes(systemCode) ? (stage === 'application_record' ?
        '安装记录被占用或写入锁尚未释放。请关闭其他 Red Magic 实例后重试；如果仍然失败，请复制诊断信息。' :
        '保存组件时遇到已有文件或目录占用。请关闭其他 Red Magic 实例后重试；如果仍然失败，请复制诊断信息。') :
      systemCode === 'EINVAL' && stage === 'protocol_initialize' ? '系统未接受通信检查进程的启动参数。请复制诊断信息，以便核对本机启动环境。' :
      '本机组件操作遇到系统错误，请复制诊断信息后重试。';
    return { code: 'local_system_error', systemCode, message };
  }
  return { code: error instanceof TypeError ? 'internal_type_error' : error instanceof RangeError ? 'internal_range_error' :
    error instanceof SyntaxError ? 'internal_data_error' : 'unexpected_operation_error', systemCode,
    message: '此步骤遇到未识别的程序错误。请复制诊断信息；本地文件和登录信息没有被自动删除。' };
}
function object(value) { return value !== null && typeof value === 'object' && !Array.isArray(value); }
function clone(value) { return JSON.parse(JSON.stringify(value)); }
function digest(bytes) { return createHash('sha256').update(bytes).digest('hex'); }
function text(value, maximum = 65536) {
  return typeof value === 'string' ? value.replace(/\x1b\[[0-9;?]*[ -/]*[@-~]/gu, '').replace(/[\x00-\x08\x0b-\x1f\x7f]/gu, '').slice(0, maximum) : '';
}
function displayText(value, maximum = 512 * 1024) {
  const clean = text(value, maximum + 1);
  return clean.length > maximum ? clean.slice(0, maximum) + '\n[此条显示内容超过 512 KiB，界面已缩短；官方组件的本机原始会话记录仍保留完整内容。]' : clean;
}
function parseVersion(value) {
  if (typeof value !== 'string' || !/^[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,6}$/u.test(value)) fail('release_version_invalid', '官方组件版本格式未通过检查。');
  const parts = value.split('.').map(Number);
  if (parts[0] < MIN_VERSION[0] || parts[0] === MIN_VERSION[0] && (parts[1] < MIN_VERSION[1] ||
      parts[1] === MIN_VERSION[1] && parts[2] < MIN_VERSION[2])) fail('release_too_old', '官方组件版本过旧，请重新准备最新版本。');
  return value;
}
function platformKey(platform = process.platform, arch = process.arch) {
  if (!['x64', 'arm64'].includes(arch) || !['darwin', 'win32', 'linux'].includes(platform) ||
      platform === 'win32' && arch !== 'x64') fail('platform_unsupported', '此安装包不支持当前系统或处理器架构。');
  if (platform === 'darwin' && process.platform === 'darwin' && Number(os.release().split('.')[0]) < 22) fail('macos_too_old', '个人模式需要 macOS 13 或更新版本。');
  if (platform === 'linux' && process.platform === 'linux' && !process.report?.getReport().header.glibcVersionRuntime) return platform + '-' + arch + '-musl';
  return platform + '-' + arch;
}
function officialUrl(value) {
  let url; try { url = new URL(value); } catch { fail('download_url_invalid', '官方组件下载地址无效。'); }
  if (url.protocol !== 'https:' || url.hostname !== 'downloads.claude.ai' || url.port || url.username || url.password || url.search || url.hash ||
      !(url.pathname === '/keys/claude-code.asc' || /^\/claude-code-releases\/(?:latest|stable|[0-9]+\.[0-9]+\.[0-9]+\/(?:manifest\.json(?:\.sig)?|(?:darwin|win32|linux)-(?:x64|arm64)(?:-musl)?\/claude(?:\.exe)?))$/u.test(url.pathname))) {
    fail('download_url_invalid', '只允许从官方发布服务器下载已验证的组件。');
  }
  return url;
}
function loginUrl(value) {
  let url; try { url = new URL(value); } catch { return null; }
  if (url.protocol !== 'https:' || url.port || url.username || url.password || url.hash ||
      !['claude.ai', 'console.anthropic.com', 'platform.claude.com'].includes(url.hostname) ||
      url.pathname !== '/oauth/authorize' || url.href.length > 8192 ||
      url.searchParams.get('response_type') !== 'code') return null;
  return url.href;
}
function manifestEntry(raw, version, platform) {
  let document; try { document = JSON.parse(raw.toString('utf8')); } catch { fail('manifest_invalid', '官方组件清单无法解析。'); }
  const item = document?.platforms?.[platform], expected = platform.startsWith('win32-') ? 'claude.exe' : 'claude';
  if (document.version !== version || !object(item) || item.binary !== expected || !HASH.test(item.checksum || '') ||
      !Number.isSafeInteger(item.size) || item.size < 1 || item.size > MAX_BINARY) fail('manifest_invalid', '官方组件清单的平台、大小或校验值不符合要求。');
  return { version, platform, size: item.size, sha256: item.checksum, filename: expected, manifestSha256: digest(raw) };
}
function makeEnv(root, inherited = process.env) {
  const allowed = new Set(['HOME', 'USERPROFILE', 'HOMEDRIVE', 'HOMEPATH', 'USERNAME', 'USER', 'LOGNAME', 'PATH',
    'SystemRoot', 'SYSTEMROOT', 'WINDIR', 'ComSpec', 'COMSPEC', 'PATHEXT', 'TEMP', 'TMP', 'TMPDIR', 'LANG', 'LC_ALL',
    'LC_CTYPE', 'SHELL', 'DISPLAY', 'WAYLAND_DISPLAY', 'DBUS_SESSION_BUS_ADDRESS', 'XDG_RUNTIME_DIR', 'SSH_AUTH_SOCK',
    'HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'NO_PROXY', 'http_proxy', 'https_proxy', 'all_proxy', 'no_proxy',
    'SSL_CERT_FILE', 'SSL_CERT_DIR', 'NODE_EXTRA_CA_CERTS', 'CURL_CA_BUNDLE']);
  const env = {};
  for (const [key, value] of Object.entries(inherited)) if (allowed.has(key) && typeof value === 'string') env[key] = value;
  env.CLAUDE_CONFIG_DIR = path.join(root, 'claude-config');
  env.ANTHROPIC_CONFIG_DIR = path.join(root, 'anthropic-profiles');
  env.DISABLE_AUTOUPDATER = '1';
  env.DISABLE_UPDATES = '1';
  env.CLAUDE_CODE_DISABLE_BACKGROUND_TASKS = '1';
  env.CLAUDE_CODE_DISABLE_AUTO_MEMORY = '1';
  env.CLAUDE_CODE_AUTO_CONNECT_IDE = '0';
  env.CLAUDE_CODE_SDK_READS_SESSION_STATE = '1';
  return env;
}
function sessionArgs(sessionId, resume) {
  const args = ['--setting-sources=user', '--settings', JSON.stringify(SETTINGS),
    '--print', '--input-format', 'stream-json', '--output-format', 'stream-json', '--verbose',
    '--include-partial-messages', '--permission-mode', 'default', '--permission-prompt-tool', 'stdio',
    '--strict-mcp-config', '--mcp-config', '{"mcpServers":{}}', '--no-chrome', '--disable-slash-commands'];
  if (sessionId) {
    if (!UUID.test(sessionId)) fail('session_invalid', '会话标识无效。');
    args.push((resume ? '--resume=' : '--session-id=') + sessionId);
  }
  return args;
}
async function downloadWithFetch(url, { maximum, destination, expectedSize, expectedHash, signal, onProgress, fetchImpl }) {
  const controller = new AbortController(), cancel = () => controller.abort();
  if (signal?.aborted) cancel(); else signal?.addEventListener('abort', cancel, { once: true });
  let output = null, created = false, count = 0, lastProgress = 0, idle = null, reader = null;
  const overall = setTimeout(cancel, destination ? 30 * 60 * 1000 : 60000);
  const armIdle = () => { clearTimeout(idle); idle = setTimeout(cancel, 30000); };
  const hash = createHash('sha256'), chunks = [];
  try {
    armIdle();
    const response = await fetchImpl(url.href, { method: 'GET', redirect: 'error', credentials: 'omit', cache: 'no-store',
      signal: controller.signal, headers: { 'Accept-Encoding': 'identity', 'User-Agent': 'Red-Magic-Desktop/4.26' } });
    if (response.status !== 200 || response.redirected || response.url && response.url !== url.href ||
        response.headers.get('content-encoding') && response.headers.get('content-encoding') !== 'identity' ||
        !response.body || typeof response.body.getReader !== 'function') {
      fail('download_response_invalid', '官方组件服务器返回了非预期响应；没有跟随跳转。');
    }
    const length = response.headers.get('content-length');
    if (length && (!/^[0-9]+$/u.test(length) || Number(length) > maximum || expectedSize && Number(length) !== expectedSize)) fail('download_size_invalid', '官方组件下载大小与发布清单不符。');
    if (destination) { output = fs.openSync(destination, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600); created = true; }
    reader = response.body.getReader();
    while (true) {
      const { done, value } = await reader.read(); if (done) break;
      if (controller.signal.aborted) fail('operation_canceled', '已取消官方组件下载。');
      armIdle(); const chunk = Buffer.from(value); count += chunk.length;
      if (count > maximum || expectedSize && count > expectedSize) fail('download_limit', '官方组件下载超过了清单规定的大小。');
      hash.update(chunk); if (output !== null) fs.writeSync(output, chunk); else chunks.push(chunk);
      if (onProgress && count - lastProgress >= 4 * 1024 * 1024) { lastProgress = count; onProgress({ received: count, total: expectedSize || null }); }
    }
    const actual = hash.digest('hex');
    if (expectedSize && count !== expectedSize || expectedHash && actual !== expectedHash) fail('download_checksum_invalid', '官方组件大小或 SHA-256 校验不通过，未安装该文件。');
    if (output !== null) { fs.fsyncSync(output); fs.closeSync(output); output = null; }
    return destination ? { size: count, sha256: actual } : Buffer.concat(chunks);
  } catch (error) {
    if (reader) { try { await reader.cancel(); } catch {} }
    if (output !== null) { fs.closeSync(output); output = null; }
    if (created && destination) { try { fs.unlinkSync(destination); } catch {} }
    throw error instanceof PersonalError ? error : new PersonalError('download_failed', '官方组件下载未完成，请检查网络后重试。');
  } finally {
    clearTimeout(overall); clearTimeout(idle); signal?.removeEventListener('abort', cancel);
  }
}
async function downloadOfficial(value, { maximum, destination, expectedSize, expectedHash, signal, onProgress, fetchImpl } = {}) {
  const url = officialUrl(value);
  if (!Number.isSafeInteger(maximum) || maximum < 1 || maximum > MAX_BINARY) fail('download_limit_invalid', '官方组件下载上限无效。');
  if (typeof fetchImpl === 'function') return downloadWithFetch(url, { maximum, destination, expectedSize, expectedHash, signal, onProgress, fetchImpl });
  return new Promise((resolve, reject) => {
    let completed = false, output = null, created = false, count = 0, lastProgress = 0;
    const chunks = [], hash = createHash('sha256');
    const finish = (error, value) => {
      if (completed) return; completed = true; clearTimeout(overall);
      if (output !== null) { try { if (!error) fs.fsyncSync(output); } catch (e) { error = e; } fs.closeSync(output); }
      if (error && created && destination) { try { fs.unlinkSync(destination); } catch {} }
      error ? reject(error instanceof PersonalError ? error : new PersonalError('download_failed', '官方组件下载未完成，请检查网络后重试。')) : resolve(value);
    };
    const request = https.get(url, { signal, timeout: 30000, headers: { 'Accept-Encoding': 'identity', 'User-Agent': 'Red-Magic-Desktop/4.26' } }, response => {
      if (response.statusCode !== 200 || response.headers['content-encoding'] && response.headers['content-encoding'] !== 'identity') {
        response.resume(); return finish(new PersonalError('download_response_invalid', '官方组件服务器返回了非预期响应；没有跟随跳转。'));
      }
      const length = response.headers['content-length'];
      if (length && (!/^[0-9]+$/u.test(length) || Number(length) > maximum || expectedSize && Number(length) !== expectedSize)) {
        response.destroy(); return finish(new PersonalError('download_size_invalid', '官方组件下载大小与发布清单不符。'));
      }
      try { if (destination) { output = fs.openSync(destination, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600); created = true; } }
      catch (error) { response.destroy(); return finish(error); }
      response.on('data', chunk => {
        if (completed) return;
        count += chunk.length;
        if (count > maximum || expectedSize && count > expectedSize) { response.destroy(); return finish(new PersonalError('download_limit', '官方组件下载超过了清单规定的大小。')); }
        hash.update(chunk);
        try { if (output !== null) fs.writeSync(output, chunk); else chunks.push(chunk); }
        catch (error) { response.destroy(); return finish(error); }
        if (onProgress && count - lastProgress >= 4 * 1024 * 1024) { lastProgress = count; onProgress({ received: count, total: expectedSize || null }); }
      });
      response.on('error', finish);
      response.on('end', () => {
        if (completed) return;
        const actual = hash.digest('hex');
        if (expectedSize && count !== expectedSize || expectedHash && actual !== expectedHash) return finish(new PersonalError('download_checksum_invalid', '官方组件大小或 SHA-256 校验不通过，未安装该文件。'));
        finish(null, destination ? { size: count, sha256: actual } : Buffer.concat(chunks));
      });
    });
    const overall = setTimeout(() => { request.destroy(); finish(new PersonalError('download_timeout', '官方组件下载超时，请重试。')); }, destination ? 30 * 60 * 1000 : 60000);
    request.on('timeout', () => request.destroy(new Error('timeout')));
    request.on('error', finish);
  });
}
function capture(executable, args, options, spawnImpl = spawn, maximum = MAX_METADATA, timeout = 30000) {
  return new Promise((resolve, reject) => {
    let child, size = 0, out = [], err = [], settled = false, aborted = false;
    const { signal, ...processOptions } = options;
    if (signal?.aborted) return reject(new PersonalError('operation_canceled', '已取消当前操作。'));
    const abort = () => { aborted = true; child.kill('SIGKILL'); };
    const finish = (error, result) => {
      if (settled) return; settled = true; clearTimeout(timer); signal?.removeEventListener('abort', abort);
      error ? reject(error) : resolve(result);
    };
    try { child = spawnImpl(executable, args, { ...processOptions, shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] }); }
    catch (error) { return reject(componentSpawnFailure(error)); }
    const timer = setTimeout(() => { child.kill('SIGKILL'); finish(new PersonalError('component_timeout', '本机官方组件检查超时。')); }, timeout);
    const receive = bucket => chunk => { size += chunk.length; if (size > maximum) { child.kill('SIGKILL'); finish(new PersonalError('component_output_limit', '官方组件返回的数据超过检查上限。')); } else bucket.push(chunk); };
    child.stdout.on('data', receive(out)); child.stderr.on('data', receive(err));
    signal?.addEventListener('abort', abort, { once: true });
    if (signal?.aborted) abort();
    child.on('error', error => finish(componentSpawnFailure(error)));
    child.on('close', (code, exitSignal) => finish(aborted ? new PersonalError('operation_canceled', '已取消当前操作。') : null,
      { code, signal: exitSignal, stdout: Buffer.concat(out), stderr: Buffer.concat(err) }));
  });
}

// The wire envelopes follow Anthropic's public claude-agent-sdk-python Query and
// SubprocessCLITransport implementation. No API/OAuth traffic is implemented here.
class ProtocolProcess {
  constructor(binary, args, options, spawnImpl, onFrame, onExit) {
    this.pending = new Map(); this.closed = false; this.onFrame = onFrame; this.onExit = onExit;
    this.buffer = ''; this.decoder = new StringDecoder('utf8'); this.error = null; this.stderrBytes = 0;
    try { this.child = spawnImpl(binary, args, { ...options, shell: false, windowsHide: true, stdio: ['pipe', 'pipe', 'pipe'] }); }
    catch (error) { throw componentSpawnFailure(error); }
    this.done = new Promise(resolve => { this.resolveDone = resolve; });
    this.child.stdout.on('data', chunk => {
      try {
        this.buffer += this.decoder.write(chunk);
        let end;
        while ((end = this.buffer.indexOf('\n')) >= 0) {
          const line = this.buffer.slice(0, end).trim(); this.buffer = this.buffer.slice(end + 1);
          if (!line) continue;
          if (Buffer.byteLength(line) > MAX_FRAME) fail('protocol_limit', '官方组件返回的单条消息过大。');
          let frame; try { frame = JSON.parse(line); } catch { fail('protocol_invalid', '官方组件返回了无法识别的通信数据，已停止会话。'); }
          if (!object(frame) || typeof frame.type !== 'string') fail('protocol_invalid', '官方组件通信格式不符合要求。');
          if (frame.type === 'control_response') {
            const response = frame.response, pending = this.pending.get(response?.request_id);
            if (pending) {
              clearTimeout(pending.timer); this.pending.delete(response.request_id);
              if (response.subtype === 'success' && object(response.response)) pending.resolve(response.response);
              else pending.reject(new PersonalError('protocol_control_failed', '官方组件拒绝了通信请求，请重新准备组件。'));
            }
          } else this.onFrame?.(frame);
        }
        if (Buffer.byteLength(this.buffer) > MAX_FRAME) fail('protocol_limit', '官方组件返回的单条消息过大。');
      } catch (error) { this.error = error; this.child.kill('SIGTERM'); }
    });
    // Diagnostic stderr can contain local paths or auth hints. Never relay it to
    // the renderer or persist it. Bound it to prevent an uncontrolled stream.
    this.child.stderr.on('data', chunk => { this.stderrBytes += chunk.length; if (this.stderrBytes > MAX_FRAME) { this.error = new PersonalError('protocol_stderr_limit', '官方组件诊断输出超过上限。'); this.child.kill('SIGTERM'); } });
    this.child.stdin.on('error', () => {});
    this.child.on('error', error => { this.error = componentSpawnFailure(error); });
    this.child.on('close', (code, signal) => {
      this.closed = true;
      for (const pending of this.pending.values()) { clearTimeout(pending.timer); pending.reject(this.error || new PersonalError('component_exited', '官方组件已退出。')); }
      this.pending.clear(); this.resolveDone({ code, signal, error: this.error });
      this.onExit?.({ code, signal, error: this.error });
    });
  }
  write(frame) {
    if (this.closed || this.child.stdin.destroyed) fail('component_exited', '官方组件已退出，请重新发送。');
    this.child.stdin.write(JSON.stringify(frame) + '\n');
  }
  control(request, timeout = 30000) {
    const id = randomUUID();
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => { this.pending.delete(id); reject(new PersonalError('protocol_timeout', '官方组件没有及时响应，请取消后重试。')); }, timeout);
      this.pending.set(id, { resolve, reject, timer });
      try { this.write({ type: 'control_request', request_id: id, request }); }
      catch (error) { clearTimeout(timer); this.pending.delete(id); reject(error); }
    });
  }
  reply(id, response) { this.write({ type: 'control_response', response: { subtype: 'success', request_id: id, response } }); }
  async stop() {
    if (this.closed) return this.done;
    try { this.child.stdin.end(); } catch {}
    // Match the official SDK's EOF grace so the CLI can flush its resumable
    // session before TERM. GUI display history does not replace that transcript.
    const term = setTimeout(() => { if (!this.closed) this.child.kill('SIGTERM'); }, 5000);
    const kill = setTimeout(() => { if (!this.closed) this.child.kill('SIGKILL'); }, 10000);
    try { return await this.done; } finally { clearTimeout(term); clearTimeout(kill); }
  }
}

class PersonalRuntime {
  constructor(options = {}) {
    if (!path.isAbsolute(options.stateRoot || '')) fail('state_root_invalid', '个人模式存储目录必须是绝对路径。');
    this.root = options.stateRoot; this.onState = options.onState; this.openExternal = options.openExternal;
    this.fetchOfficial = typeof options.fetchOfficial === 'function' ? options.fetchOfficial : null;
    this.resolveProxyEnvironment = typeof options.resolveProxyEnvironment === 'function' ? options.resolveProxyEnvironment : null;
    this.verifyWindowsBinary = options.verifyWindowsBinary || windows.verifyBinary;
    this.deps = options[PRIVATE_DEPS] || {};
    this.spawn = this.deps.spawn || spawn;
    this.monotonicNow = this.deps.monotonicNow || (() => performance.now());
    this.preparationTiming = null;
    this.platform = platformKey(this.deps.platform || process.platform, this.deps.arch || process.arch);
    this.env = makeEnv(this.root, this.deps.env || process.env);
    this.inheritedProxy = Object.freeze(Object.fromEntries([...PROXY_KEYS, 'ALL_PROXY', 'all_proxy']
      .filter(key => typeof this.env[key] === 'string').map(key => [key, this.env[key]])));
    this.selection = null; this.process = null; this.loginProcess = null; this.loginAddress = null;
    this.processProxyKey = null; this.stopping = null; this.canceling = false;
    this.pendingApprovals = new Map(); this.operation = null; this.abort = null; this.closed = false;
    this.activePreparation = false; this.preparationStage = 'runtime_operation'; this.candidateCacheAvailable = false;
    this.releaseLock = null;
    this.activeSession = null; this.persisted = { schema: 1, project: null, sessionId: null, sessions: [] };
    this.state = { schema: 1, runtime: { ready: false, version: null, platform: this.platform, verified: false, checking: false, progress: null },
      auth: { loggedIn: false, authMethod: 'none', subscriptionType: null, loginRunning: false, canOpenLogin: false },
      network: { source: 'unknown', statusText: '连接官方服务前检查网络设置。' },
      project: null, phase: 'idle', busy: false, sessionId: null, sessions: [], messages: [], approval: null,
      statusText: '准备个人模式后，登录本人的官方账户并选择项目。', error: null, diagnostic: null, preparation: null };
    this.initialAbort = new AbortController(); this.initializing = true;
    this.initialized = this._initialize(this.initialAbort.signal).catch(error => { this._error(error); }).finally(() => { this.initializing = false; this._publish(); });
  }
  _publish() {
    this.state.busy = BUSY.has(this.state.phase) || !!this.stopping || this.canceling;
    this.state.auth.loginRunning = this.state.phase === 'login';
    this.state.auth.canOpenLogin = !!this.loginAddress && !!this.loginProcess;
    this.state.sessions = this.persisted.sessions.map(({ id, title, project, updatedAt }) => ({ id, title, project, updatedAt }));
    this.state.approval = this.pendingApprovals.size ? clone(this.pendingApprovals.values().next().value.public) : null;
    if (!this.closed) { try { this.onState?.(this._snapshot()); } catch {} }
  }
  _snapshot() {
    const result = clone(this.state), timing = this.preparationTiming;
    if (timing && result.preparation?.status === 'running') {
      const now = this.monotonicNow();
      result.preparation.durationMs = this._elapsed(timing.started, now);
      const step = result.preparation.stages.at(-1);
      if (step) step.durationMs = this._elapsed(timing.stageStarted, now);
    }
    return result;
  }
  _elapsed(start, end) {
    return Number.isFinite(end - start) ? Math.min(Number.MAX_SAFE_INTEGER, Math.max(0, Math.round(end - start))) : 0;
  }
  _beginPreparationTiming() {
    const now = this.monotonicNow();
    this.preparationTiming = { started: now, stageStarted: now };
    this.state.preparation = { schema: 1, operation: 'prepare', status: 'running',
      startedAt: new Date().toISOString(), finishedAt: null, durationMs: 0, truncated: false, stages: [] };
    this._recordPreparationStage('latest_metadata');
  }
  _recordPreparationStage(stage) {
    const report = this.state.preparation, timing = this.preparationTiming;
    if (!timing || report?.status !== 'running') return;
    const last = report.stages.at(-1);
    if (last?.stage === stage) return;
    const now = this.monotonicNow(), at = new Date().toISOString();
    if (last) { last.durationMs = this._elapsed(timing.stageStarted, now); last.status = 'completed'; last.finishedAt = at; }
    if (report.stages.length >= MAX_PREPARATION_STEPS) { report.stages.shift(); report.truncated = true; }
    report.stages.push({ stage, stageLabel: PREPARATION_STAGES[stage], status: 'running',
      startedAt: at, finishedAt: null, durationMs: 0 });
    report.durationMs = this._elapsed(timing.started, now); timing.stageStarted = now;
  }
  _finishPreparationTiming(status) {
    const report = this.state.preparation, timing = this.preparationTiming;
    if (!timing || report?.status !== 'running') return;
    const now = this.monotonicNow(), at = new Date().toISOString(), last = report.stages.at(-1);
    if (last) { last.durationMs = this._elapsed(timing.stageStarted, now); last.status = status; last.finishedAt = at; }
    report.durationMs = this._elapsed(timing.started, now); report.status = status; report.finishedAt = at;
    this.preparationTiming = null;
  }
  _phase(phase, statusText) { this.state.phase = phase; this.state.statusText = statusText; this.state.error = null; this.state.diagnostic = null; this._publish(); }
  _preparationStep(stage) {
    if (!this.activePreparation) return;
    if (!Object.hasOwn(PREPARATION_STAGES, stage)) fail('preparation_stage_invalid', '组件准备阶段无效。');
    this._recordPreparationStage(stage);
    this.preparationStage = stage;
    this.state.runtime.preparationStage = stage; this.state.runtime.preparationStageLabel = PREPARATION_STAGES[stage];
    this.state.runtime.progress = null;
    this.state.statusText = stage === 'ready' ? '官方组件已准备好。' : '正在' + PREPARATION_STAGES[stage] + '。';
    this._publish();
  }
  _candidateCached() {
    this.candidateCacheAvailable = true; this.state.runtime.candidateCached = true; this._publish();
  }
  _error(error) {
    if (this.closed) return;
    const stage = this.activePreparation ? this.preparationStage : 'runtime_operation';
    const failure = publicFailure(error, stage), cached = this.activePreparation && this.candidateCacheAvailable;
    if (this.activePreparation) this._finishPreparationTiming('failed');
    const message = (this.activePreparation ? PREPARATION_STAGES[stage] + '未完成。' : '') + failure.message +
      (cached ? ' 已保留已验证的下载文件；重试会先重新校验缓存，无需重复下载同一文件。' : '');
    this.state.phase = 'error';
    this.state.error = message;
    this.state.diagnostic = { schema: 1, operation: this.activePreparation ? 'prepare' : 'runtime', stage,
      stageLabel: PREPARATION_STAGES[stage], code: failure.code, systemCode: failure.systemCode, message,
      at: new Date().toISOString(), cachedCandidateAvailable: cached, cacheStatus: cached ? 'recheck_required' : 'none' };
    // Persist only the safe public record. Never write raw exception text,
    // stack, stdout, stderr, credentials, proxy values, or local paths.
    // Storage failure must not replace the original failure shown in the UI.
    try { if (this.releaseLock) storage.atomicFile(this.root, 'personal-diagnostic.json', Buffer.from(JSON.stringify(this.state.diagnostic) + '\n')); } catch {}
    this.state.statusText = this.state.error; this.state.runtime.checking = false; this._publish();
  }
  _idle() {
    if (this.state.busy || this.operation || this.stopping || this.canceling) fail('personal_busy', '请先完成或取消当前个人模式操作。');
    if (this.closed) fail('personal_closed', '个人模式正在关闭。');
    if (!this.releaseLock) fail('personal_unavailable', this.state.error || '个人模式存储不可用，请关闭其他实例后重新打开。');
  }
  _saveIndex() { storage.atomicFile(this.root, 'personal-state.json', Buffer.from(JSON.stringify(this.persisted) + '\n')); }
  _lock() {
    const file = path.join(this.root, 'personal-instance.lock');
    if (fs.existsSync(file)) {
      const original = storage.readFile(file, 2048);
      let record; try { record = JSON.parse(original.bytes); } catch { fail('personal_lock_invalid', '个人模式运行锁损坏，请关闭其他 Red Magic 窗口后检查。'); }
      if (!Number.isSafeInteger(record.pid) || record.pid < 1 || !UUID.test(record.id || '')) fail('personal_lock_invalid', '个人模式运行锁格式无效。');
      let alive = true; try { process.kill(record.pid, 0); } catch (error) { if (error.code === 'ESRCH') alive = false; }
      if (alive) fail('personal_in_use', '另一个 Red Magic 进程正在使用此个人模式，请回到已打开的窗口。');
      if (storage.readFile(file, 2048).sha256 !== original.sha256) fail('personal_lock_changed', '个人模式运行锁已被另一个进程更新。');
      fs.unlinkSync(file);
    }
    const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    const identity = fs.fstatSync(fd);
    try { fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, id: randomUUID() }) + '\n'); fs.fsyncSync(fd); }
    catch (error) { fs.closeSync(fd); throw error; }
    this.releaseLock = () => {
      try {
        const current = fs.lstatSync(file);
        if (current.dev === identity.dev && current.ino === identity.ino && current.isFile()) fs.unlinkSync(file);
      } finally { fs.closeSync(fd); }
    };
  }
  _saveSession() {
    if (!this.activeSession) return;
    const bytes = Buffer.from(JSON.stringify(this.activeSession) + '\n');
    if (bytes.length > MAX_SESSION) fail('session_limit', '当前会话显示历史已到容量上限，请新建会话；官方会话文件仍保存在本机。');
    storage.atomicFile(path.join(this.root, 'sessions'), this.activeSession.id + '.json', bytes);
    const entry = this.persisted.sessions.find(item => item.id === this.activeSession.id);
    if (entry) { entry.updatedAt = this.activeSession.updatedAt; entry.title = this.activeSession.title; entry.started = this.activeSession.started; }
    this._saveIndex();
  }
  _message(role, value, id = randomUUID()) {
    const message = { id, role, text: displayText(value), at: new Date().toISOString() };
    if (!this.activeSession) return;
    this.activeSession.messages.push(message); this.activeSession.updatedAt = message.at;
    this.state.messages = this.activeSession.messages; this._saveSession(); this._publish(); return message;
  }
  async _initialize(signal) {
    storage.directory(this.root, true);
    this._lock();
    for (const name of ['claude-config', 'anthropic-profiles', 'versions', 'sessions']) storage.directory(path.join(this.root, name), true);
    const saved = path.join(this.root, 'personal-state.json');
    if (fs.existsSync(saved)) {
      let value; try { value = JSON.parse(storage.readFile(saved, MAX_METADATA).bytes); } catch { fail('state_invalid', '个人模式状态文件损坏或权限不安全。'); }
      if (value.schema !== 1 || !Array.isArray(value.sessions) || value.sessions.length > 200 ||
          value.sessions.some(item => !object(item) || !UUID.test(item.id || '') || typeof item.project !== 'string' || !path.isAbsolute(item.project) || typeof item.title !== 'string') ||
          value.project !== null && (!object(value.project) || !path.isAbsolute(value.project.path || '')) ||
          value.sessionId !== null && !UUID.test(value.sessionId || '')) fail('state_invalid', '个人模式历史索引格式不符合要求。');
      this.persisted = value; this.state.project = value.project; this.state.sessionId = value.sessionId;
      if (value.sessionId) this._loadSession(value.sessionId);
    }
    const receipt = path.join(this.root, 'application.json');
    if (fs.existsSync(receipt)) {
      let value; try { value = JSON.parse(storage.readFile(receipt, 16384).bytes); } catch { fail('application_receipt_invalid', '官方组件安装记录损坏。'); }
      this._validateSelection(value); this.selection = value;
      this._phase('preparing', '正在检查已安装的个人模式组件。');
      await this._verifyInstalled(value, signal);
      this.state.runtime = { ready: true, version: value.version, platform: this.platform, verified: true, checking: false, progress: null };
      await this._authStatus(signal);
      this._active(signal);
      this._phase('idle', this.state.auth.loggedIn ? '个人模式已准备好，选择项目后即可使用。' : '个人模式已准备好，请登录本人的官方账户。');
    }
    this._publish();
  }
  _validateSelection(value) {
    parseVersion(value?.version);
    if (value?.schema !== 1 || value.platform !== this.platform || !HASH.test(value.sha256 || '') ||
        !Number.isSafeInteger(value.size) || value.size < 1 || value.size > MAX_BINARY ||
        typeof value.binary !== 'string' || !path.isAbsolute(value.binary) ||
        path.dirname(value.binary) !== path.join(this.root, 'versions', value.version + '-' + value.platform + '-' + value.sha256.slice(0, 16)) ||
        path.resolve(value.binary) !== value.binary ||
        path.basename(value.binary) !== (this.platform.startsWith('win32-') ? 'claude.exe' : 'claude')) fail('application_receipt_invalid', '官方组件安装记录未通过路径和平台检查。');
  }
  async _checkHash(selection, signal = this.abort?.signal) {
    this._active(signal);
    storage.directory(path.dirname(selection.binary));
    const stat = fs.lstatSync(selection.binary);
    if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || stat.size !== selection.size ||
        process.platform !== 'win32' && (stat.uid !== process.getuid() || stat.mode & 0o077)) fail('binary_properties_invalid', '官方组件的权限或文件状态已改变，请重新准备。');
    // The dedicated Windows image verifier checks the ACL, identity and hash
    // below. windows.file is deliberately limited to small configuration files.
    const hash = createHash('sha256'), stream = fs.createReadStream(selection.binary, { flags: fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW });
    for await (const chunk of stream) { this._active(signal); hash.update(chunk); }
    const after = fs.lstatSync(selection.binary);
    if (hash.digest('hex') !== selection.sha256 || stat.dev !== after.dev || stat.ino !== after.ino || stat.size !== after.size || stat.mtimeMs !== after.mtimeMs) fail('binary_checksum_invalid', '官方组件文件已被修改，停止运行。');
  }
  async _verifyInstalled(selection, signal = this.abort?.signal) {
    await this._checkHash(selection, signal); this._active(signal);
    if (this.deps.verifyBinary) return this.deps.verifyBinary(selection, signal);
    if (this.platform.startsWith('darwin-')) {
      const requirement = 'anchor apple generic and certificate leaf[subject.OU] = "Q6L2SF6YDW" and certificate leaf[subject.CN] = "Developer ID Application: Anthropic PBC (Q6L2SF6YDW)"';
      const check = await capture('/usr/bin/codesign', ['--verify', '--strict', '--test-requirement', requirement, selection.binary], { env: this.env, signal }, this.spawn);
      const gatekeeper = check.code === 0 && await capture('/usr/sbin/spctl', ['--assess', '--type', 'execute', selection.binary], { env: this.env, signal }, this.spawn, 65536, 120000);
      if (check.code !== 0 || !gatekeeper || gatekeeper.code !== 0) fail('mac_signature_invalid', '官方组件未通过 Anthropic 签名或 macOS 安全检查。');
    } else if (this.platform.startsWith('win32-')) {
      if (typeof this.verifyWindowsBinary !== 'function') fail('windows_verifier_missing', '此安装包缺少 Windows 发布者校验组件，请安装完整版本。');
      let verification;
      try { verification = await this.verifyWindowsBinary(selection.binary, selection.sha256, { signal }); }
      catch {
        this._active(signal);
        fail('windows_signature_invalid', 'Windows 官方组件的权限、校验值或 Anthropic 发布者签名未通过验证。请检查网络后重新准备；未启用该程序。');
      }
      this._active(signal);
      if (!object(verification) || verification.authenticode_verified !== true || verification.sha256 !== selection.sha256 ||
          verification.bytes !== selection.size || verification.machine !== this.platform.split('-')[1]) fail('windows_signature_contract', 'Windows 官方组件的发布者验证或处理器架构不符合发布清单。');
    } else {
      const directory = path.dirname(selection.binary);
      const raw = storage.readFile(path.join(directory, 'manifest.json'), MAX_METADATA).bytes;
      const item = manifestEntry(raw, selection.version, selection.platform);
      if (item.sha256 !== selection.sha256 || item.size !== selection.size) fail('manifest_receipt_mismatch', '官方组件清单与安装记录不一致。');
      await this._gpgVerify(directory, signal);
    }
  }
  async _gpgVerify(directory, signal = this.abort?.signal) {
    const gpg = ['/usr/bin/gpg', '/usr/local/bin/gpg'].find(file => fs.existsSync(file) && fs.statSync(file).isFile());
    if (!gpg) fail('gpg_missing', 'Linux 验收环境需要 GnuPG 校验官方发布清单。');
    for (const name of ['release-key.asc', 'manifest.json', 'manifest.json.sig']) storage.readFile(path.join(directory, name), MAX_METADATA);
    const home = fs.mkdtempSync(path.join(this.root, 'gpg-')); fs.chmodSync(home, 0o700);
    const base = ['--homedir', home, '--no-options', '--batch', '--no-auto-key-retrieve', '--no-autostart'];
    const run = args => capture(gpg, base.concat(args), { env: this.env, signal }, this.spawn);
    try {
      const key = await run(['--with-colons', '--fingerprint', '--show-keys', path.join(directory, 'release-key.asc')]);
      const fingerprints = []; let primary = false;
      for (const line of key.stdout.toString('utf8').split('\n')) {
        const fields = line.split(':'); if (fields[0] === 'pub') primary = true; else if (fields[0] === 'sub') primary = false;
        else if (fields[0] === 'fpr' && primary) { fingerprints.push(fields[9]); primary = false; }
      }
      if (key.code !== 0 || fingerprints.length !== 1 || fingerprints[0] !== FINGERPRINT) fail('signing_key_invalid', '官方组件发布密钥指纹不符合固定信任值。');
      const keyring = path.join(home, 'release-key.gpg');
      if ((await run(['--output', keyring, '--dearmor', path.join(directory, 'release-key.asc')])).code !== 0) fail('signing_key_invalid', '官方组件发布密钥无法解析。');
      const check = await run(['--no-default-keyring', '--keyring', keyring, '--status-fd', '1', '--verify', path.join(directory, 'manifest.json.sig'), path.join(directory, 'manifest.json')]);
      const lines = check.stdout.toString('utf8').split('\n'), valid = lines.filter(line => line.startsWith('[GNUPG:] VALIDSIG '));
      if (check.code !== 0 || valid.length !== 1 || !valid[0].split(' ').includes(FINGERPRINT) || lines.some(line => /^\[GNUPG:\] (BADSIG|ERRSIG|REVKEYSIG|EXPSIG|EXPKEYSIG) /u.test(line))) fail('manifest_signature_invalid', '官方组件发布清单签名不通过。');
    } finally { fs.rmSync(home, { recursive: true, force: true }); }
  }
  _checkSettings() {
    storage.directory(this.env.CLAUDE_CONFIG_DIR); storage.directory(this.env.ANTHROPIC_CONFIG_DIR);
    if (fs.readdirSync(this.env.ANTHROPIC_CONFIG_DIR).length) fail('profile_override_detected', '个人模式隔离配置目录存在额外账户配置，请移走后重试。');
    const file = path.join(this.env.CLAUDE_CONFIG_DIR, 'settings.json');
    if (!fs.existsSync(file)) return;
    let value; try { value = JSON.parse(storage.readFile(file, MAX_METADATA).bytes); } catch { fail('settings_invalid', '个人模式的本机设置文件损坏或权限不安全。'); }
    if (!object(value) || ['apiKeyHelper', 'awsAuthRefresh', 'awsCredentialExport', 'gcpAuthRefresh', 'hooks'].some(key => value[key] !== undefined) ||
        object(value.env) && Object.keys(value.env).length ||
        object(value.enabledPlugins) && Object.values(value.enabledPlugins).some(enabled => enabled !== false) ||
        object(value.permissions) && (value.permissions.allow?.length || value.permissions.defaultMode && !['default', 'manual'].includes(value.permissions.defaultMode))) {
      fail('settings_override_detected', '个人模式的隔离设置含有额外脚本、插件或自动授权配置，请恢复默认设置后重试。');
    }
  }
  async _probe(selection, signal = this.abort?.signal) {
    this._active(signal);
    this._preparationStep('configuration_check');
    this._checkSettings();
    this._preparationStep('version_check');
    const version = await capture(selection.binary, ['--version'], { cwd: this.env.CLAUDE_CONFIG_DIR, env: this.env, signal }, this.spawn, 65536);
    if (version.code !== 0 || version.stdout.toString('utf8').trim() !== selection.version + ' (Claude Code)') fail('component_version_mismatch', '官方组件实际版本与发布清单不一致。');
    this._preparationStep('capability_check');
    const help = await capture(selection.binary, ['--help'], { cwd: this.env.CLAUDE_CONFIG_DIR, env: this.env, signal }, this.spawn, MAX_METADATA);
    for (const flag of ['--input-format', '--output-format', '--permission-prompt-tool', '--setting-sources', '--strict-mcp-config', '--session-id', '--disable-slash-commands']) {
      if (help.code !== 0 || !help.stdout.toString('utf8').includes(flag)) fail('component_protocol_unsupported', '该上游版本尚未通过个人模式协议兼容检查，未启用。');
    }
    this._active(signal);
    this._preparationStep('protocol_initialize');
    const process = new ProtocolProcess(selection.binary, sessionArgs(), { cwd: this.env.CLAUDE_CONFIG_DIR, env: this.env, signal }, this.spawn, frame => {
      if (frame.type === 'control_request') process.reply(frame.request_id, { behavior: 'deny', message: 'Compatibility check does not authorize tool use.' });
    });
    try { await process.control({ subtype: 'initialize', hooks: null }); } finally { await process.stop(); }
  }
  async _recoverableStage(selected, signal) {
    const versions = path.join(this.root, 'versions'); storage.directory(versions);
    const names = fs.readdirSync(versions).filter(name => /^stage-[a-zA-Z0-9]{6}$/u.test(name)).sort();
    if (names.length > 64) fail('candidate_cache_limit', '待检查的组件缓存过多，请复制诊断信息后处理本机缓存。');
    for (const name of names) {
      this._active(signal);
      const directory = path.join(versions, name);
      let item;
      try {
        storage.directory(directory);
        item = manifestEntry(storage.readFile(path.join(directory, 'manifest.json'), MAX_METADATA).bytes,
          selected.version, selected.platform);
      } catch { continue; }
      if (item.sha256 !== selected.sha256 || item.size !== selected.size || item.filename !== selected.filename) continue;
      try { await this._checkHash({ ...selected, binary: path.join(directory, selected.filename) }, signal); }
      catch (error) {
        this._active(signal);
        // An interrupted older download may share the same manifest. It is
        // neither executed nor deleted, and cannot block a complete candidate.
        if (error instanceof PersonalError && ['binary_properties_invalid', 'binary_checksum_invalid'].includes(error.code) ||
            ['ENOENT', 'EACCES', 'EPERM'].includes(error?.code)) continue;
        throw error;
      }
      return directory;
    }
    return null;
  }
  async _install(signal) {
    if (this.deps.prepareApplication) {
      this._preparationStep('download');
      const selected = { schema: 1, ...await this.deps.prepareApplication({ stateRoot: this.root, platform: this.platform, signal, onProgress: progress => { this.state.runtime.progress = progress; this._publish(); } }) };
      this._validateSelection(selected); this._preparationStep('signature_verification');
      await this._verifyInstalled(selected, signal); this._active(signal); this._candidateCached();
      await this._probe(selected, signal); return selected;
    }
    const download = this.deps.downloadOfficial || ((url, options) => downloadOfficial(url, { ...options, fetchImpl: this.fetchOfficial }));
    this._preparationStep('latest_metadata');
    const version = parseVersion((await download(RELEASE_ROOT + '/latest', { maximum: 256, signal })).toString('ascii').trim());
    this.state.runtime.availableVersion = version; this._publish();
    this._preparationStep('release_manifest');
    const raw = await download(RELEASE_ROOT + '/' + version + '/manifest.json', { maximum: MAX_METADATA, signal });
    const item = manifestEntry(raw, version, this.platform);
    const directory = path.join(this.root, 'versions', version + '-' + this.platform + '-' + item.sha256.slice(0, 16));
    const selected = { schema: 1, ...item, binary: path.join(directory, item.filename),
      signatureMethod: this.platform.startsWith('darwin-') ? 'sha256+anthropic-codesign+gatekeeper' : this.platform.startsWith('win32-') ? 'sha256+anthropic-authenticode' : 'sha256+gpg-manifest' };
    if (fs.existsSync(directory)) {
      this._preparationStep('cache_verification'); await this._verifyInstalled(selected, signal);
      this._active(signal); this._candidateCached(); await this._probe(selected, signal); return selected;
    }
    this._preparationStep('cache_search');
    const retained = await this._recoverableStage(selected, signal);
    const stage = retained || fs.mkdtempSync(path.join(this.root, 'versions', 'stage-'));
    if (!retained) { if (process.platform === 'win32') windows.directory(stage); else fs.chmodSync(stage, 0o700); }
    const save = (name, bytes) => storage.atomicFile(stage, name, bytes);
    let verified = false, primaryError = null;
    try {
      const binary = path.join(stage, item.filename);
      if (!retained) {
        save('manifest.json', raw);
        if (this.platform.startsWith('linux-')) {
          save('manifest.json.sig', await download(RELEASE_ROOT + '/' + version + '/manifest.json.sig', { maximum: MAX_METADATA, signal }));
          save('release-key.asc', await download(KEY_URL, { maximum: MAX_METADATA, signal }));
          await this._gpgVerify(stage, signal);
        }
        this._preparationStep('download');
        await download(RELEASE_ROOT + '/' + version + '/' + this.platform + '/' + item.filename,
          { destination: binary, maximum: MAX_BINARY, expectedSize: item.size, expectedHash: item.sha256, signal,
            onProgress: progress => { this.state.runtime.progress = progress; this.state.statusText = '正在下载官方组件：' + Math.floor(progress.received / 1024 / 1024) + ' / ' + Math.ceil(progress.total / 1024 / 1024) + ' MiB'; this._publish(); } });
        if (process.platform !== 'win32') fs.chmodSync(binary, 0o500);
      }
      const staged = { ...selected, binary };
      this._preparationStep(retained ? 'cache_verification' : 'signature_verification');
      await this._verifyInstalled(staged, signal); verified = true; this._candidateCached(); this._active(signal);
      // Cache fully verified bytes before probing. Compatibility, auth or
      // receipt failures must not force another large download. A version
      // directory is a cache only; application.json is the activation record.
      this._preparationStep('candidate_commit');
      fs.renameSync(stage, directory);
      this._active(signal);
      this.candidateCacheAvailable = false; this.state.runtime.candidateCached = false;
      this._preparationStep('cache_verification'); await this._verifyInstalled(selected, signal);
      this._active(signal); this._candidateCached(); await this._probe(selected, signal);
      return selected;
    } catch (error) { primaryError = error; throw error; }
    finally {
      // Keep a signature-verified stage even if cache promotion itself fails.
      // On retry its fixed manifest and exact bytes are reverified before use.
      // Never delete an older retained stage or hide the original failure if
      // incomplete-download cleanup also fails.
      if (!verified && !retained && fs.existsSync(stage)) {
        try { fs.rmSync(stage, { recursive: true, force: true }); } catch (error) { if (!primaryError) throw error; }
      }
    }
  }
  async _authStatus(signal = this.abort?.signal, selection = this.selection, publish = true) {
    this._active(signal);
    this._preparationStep('auth_status');
    this._checkSettings();
    await this._network(signal);
    const result = await capture(selection.binary, ['--setting-sources=user', 'auth', 'status'], { cwd: this.env.CLAUDE_CONFIG_DIR, env: this.env, signal }, this.spawn, 65536);
    let value; try { value = JSON.parse(result.stdout.toString('utf8')); } catch { fail('auth_status_invalid', '无法读取官方组件的登录状态。'); }
    if (!object(value)) fail('auth_status_invalid', '官方组件返回的登录状态格式无效，未启用此版本。');
    const same = process.platform === 'win32' ? String(value.configDirectory).toLowerCase() === this.env.CLAUDE_CONFIG_DIR.toLowerCase() : value.configDirectory === this.env.CLAUDE_CONFIG_DIR;
    if (typeof value.loggedIn !== 'boolean' || !AUTH_METHODS.has(value.authMethod) || !same || result.code !== (value.loggedIn ? 0 : 1)) fail('auth_isolation_invalid', '官方组件登录状态或隔离目录不符合要求，已停止使用。');
    const auth = { loggedIn: value.loggedIn, authMethod: value.authMethod,
      subscriptionType: ['free', 'pro', 'max', 'ultra', 'team', 'enterprise'].includes(value.subscriptionType) ? value.subscriptionType : null };
    if (publish) { Object.assign(this.state.auth, auth); this._publish(); }
    return auth;
  }
  async _network(signal) {
    this._active(signal);
    let source;
    if (this.resolveProxyEnvironment) {
      const result = await new Promise((resolve, reject) => {
        const abort = () => reject(new PersonalError('operation_canceled', '已取消网络设置检查。'));
        signal?.addEventListener('abort', abort, { once: true });
        Promise.resolve().then(() => this.resolveProxyEnvironment({ signal })).then(resolve, reject)
          .finally(() => signal?.removeEventListener('abort', abort));
        if (signal?.aborted) abort();
      });
      this._active(signal);
      if (!object(result) || !['system', 'environment', 'direct'].includes(result.source) || !object(result.env) ||
          Object.keys(result.env).some(key => !PROXY_KEYS.has(key))) fail('proxy_configuration_invalid', '官方服务的代理设置格式无效。');
      for (const value of Object.values(result.env)) {
        let url; try { url = new URL(value); } catch { fail('proxy_configuration_invalid', '官方服务的代理地址无效。'); }
        if (typeof value !== 'string' || value.length > 2048 || /[\x00-\x20\x7f]/u.test(value) ||
            !['http:', 'https:'].includes(url.protocol) || !url.hostname || url.username || url.password || url.search || url.hash ||
            url.pathname !== '/') fail('proxy_configuration_invalid', '官方服务需要不含账号密码的 HTTP 或 HTTPS 代理地址。');
      }
      for (const key of [...PROXY_KEYS, 'ALL_PROXY', 'all_proxy']) delete this.env[key];
      Object.assign(this.env, result.source === 'environment' ? this.inheritedProxy : result.env); source = result.source;
    } else source = [...PROXY_KEYS].some(key => this.env[key]) ? 'environment' : 'direct';
    this.state.network = { source, statusText: source === 'system' ? '官方组件使用系统 HTTP 代理。' :
      source === 'environment' ? '官方组件使用当前用户的 HTTP 代理设置。' : '官方组件直接连接官方服务。' };
    this._publish();
  }
  _proxyKey() { return JSON.stringify([...PROXY_KEYS, 'ALL_PROXY', 'all_proxy'].map(key => [key, this.env[key] || ''])); }
  async status() { await Promise.resolve(); return this._snapshot(); }
  async refresh() {
    await this.initialized; this._idle();
    this._phase('preparing', '正在检查本机个人模式组件和登录状态。');
    this._background(async signal => {
      if (!this.selection) { this._phase('idle', '请先准备个人模式。'); return; }
      await this._stopSession(); this._active(signal);
      await this._verifyInstalled(this.selection); await this._authStatus();
      this._active(signal);
      this.state.runtime.ready = true; this.state.runtime.verified = true;
      this._phase('idle', this.state.auth.loggedIn ? '本机组件和本人登录状态检查通过。' : '本机组件检查通过，请登录本人账户。');
    });
    return this._snapshot();
  }
  _background(action) {
    const abort = this.abort || new AbortController(); this.abort = abort;
    this.operation = Promise.resolve().then(() => action(abort.signal)).catch(async error => {
      await this._stopSession();
      if (abort.signal.aborted || this.closed || error?.code === 'operation_canceled') {
        if (this.activePreparation) this._finishPreparationTiming('canceled');
        this._phase('idle', '已取消当前操作。');
      }
      else this._error(error);
    }).finally(() => {
      this.operation = null; this.abort = null; this.state.runtime.checking = false;
      this.activePreparation = false;
      if (abort.signal.aborted) this.canceling = false;
      this._publish();
    });
  }
  _active(signal) { if (this.closed || signal?.aborted || this.state.phase === 'canceling') fail('operation_canceled', '已取消当前操作。'); }
  async prepare() {
    await this.initialized; this._idle(); this.abort = new AbortController();
    this.activePreparation = true; this.preparationStage = 'latest_metadata'; this.candidateCacheAvailable = false;
    this._beginPreparationTiming();
    this.state.runtime.candidateCached = false;
    this.state.runtime.checking = true; this.state.runtime.progress = null;
    this._phase('preparing', '正在检查官方组件最新版本并验证发布文件。');
    this._background(async signal => {
      await this._stopSession();
      this._active(signal);
      const selected = await this._install(signal);
      this._active(signal);
      // An upstream auth-status schema change is a compatibility failure too.
      // Validate against the candidate before committing the selected release.
      const auth = await this._authStatus(signal, selected, false);
      this._active(signal);
      this._preparationStep('application_record');
      storage.atomicFile(this.root, 'application.json', Buffer.from(JSON.stringify(selected) + '\n'));
      this.selection = selected;
      this.state.runtime = { ready: true, version: selected.version, platform: this.platform, verified: true,
        checking: false, progress: null, latestCheckedAt: new Date().toISOString(), signatureMethod: selected.signatureMethod,
        preparationStage: 'ready', preparationStageLabel: PREPARATION_STAGES.ready, candidateCached: true };
      this.preparationStage = 'ready';
      this._finishPreparationTiming('completed');
      Object.assign(this.state.auth, auth);
      this._phase('idle', this.state.auth.loggedIn ? '最新官方组件已准备好，选择项目后即可使用。' : '最新官方组件已准备好，请登录本人的官方账户。');
    });
    return this._snapshot();
  }
  async login({ method = 'subscription' } = {}) {
    await this.initialized; this._idle();
    if (!['subscription', 'console'].includes(method)) fail('login_method_invalid', '请选择本人订阅账户或本人 Console 账户。');
    if (!this.state.runtime.ready || !this.selection) fail('component_missing', '请先准备个人模式。');
    this._phase('login', '正在启动官方登录，请在系统浏览器中完成本人登录。');
    this._background(async signal => {
      await this._stopSession(); await this._verifyInstalled(this.selection); this._checkSettings();
      await this._network(signal);
      this._active(signal);
      const child = this.spawn(this.selection.binary, ['--setting-sources=user', 'auth', 'login', method === 'console' ? '--console' : '--claudeai'],
        { cwd: this.env.CLAUDE_CONFIG_DIR, env: this.env, shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'] });
      this.loginProcess = child; this.loginAddress = null; let buffer = '', bytes = 0, canceled = false;
      const read = chunk => {
        bytes += chunk.length;
        if (bytes > MAX_METADATA) { child.kill('SIGTERM'); return; }
        buffer += chunk.toString('utf8');
        if (buffer.length > 16384) { child.kill('SIGTERM'); return; }
        let end;
        while ((end = buffer.indexOf('\n')) >= 0) {
          const line = buffer.slice(0, end); buffer = buffer.slice(end + 1);
          for (const match of line.matchAll(/https:\/\/[^\s<>"'\x1b]+/gu)) {
            const address = loginUrl(match[0]); if (address) { this.loginAddress = address; this._publish(); }
          }
        }
      };
      child.stdout.on('data', read); child.stderr.on('data', read);
      const timer = setTimeout(() => this._terminateLogin(child), 10 * 60 * 1000);
      const result = await new Promise(resolve => {
        child.on('error', () => resolve({ code: -1 }));
        child.on('close', (code, signal) => resolve({ code, signal }));
      });
      clearTimeout(timer); canceled = this.state.phase === 'canceling' || this.closed;
      this.loginProcess = null; this.loginAddress = null; buffer = '';
      if (canceled) { this._phase('idle', '已取消官方登录。'); return; }
      await this._authStatus();
      if (result.code !== 0 || !this.state.auth.loggedIn) fail('login_incomplete', '官方登录没有完成。请再次点击登录，在浏览器完成授权；此应用不接收验证码、密码或令牌。');
      this._phase('idle', '本人官方账户已登录。选择项目后即可在此窗口使用。');
    });
    return this._snapshot();
  }
  async openLogin() {
    await this.initialized;
    const address = loginUrl(this.loginAddress);
    if (!this.loginProcess || !address || typeof this.openExternal !== 'function') fail('login_link_unavailable', '官方登录链接尚未就绪，请稍候。');
    await this.openExternal(address); return this._snapshot();
  }
  _terminateLogin(child) {
    child.kill('SIGTERM');
    setTimeout(() => { if (this.loginProcess === child) child.kill('SIGKILL'); }, 4000).unref();
  }
  _project(project) {
    if (typeof project !== 'string' || !path.isAbsolute(project) || /[\x00-\x1f]/u.test(project) || project.length > 32760) fail('project_invalid', '请选择一个有效的本机项目文件夹。');
    const resolved = fs.realpathSync(project), info = fs.lstatSync(project);
    if (!info.isDirectory() || info.isSymbolicLink() || path.resolve(project) !== resolved ||
        resolved === path.parse(resolved).root || resolved === os.homedir() ||
        resolved === this.root || resolved.startsWith(this.root + path.sep) ||
        process.platform !== 'win32' && (info.uid !== process.getuid() || info.mode & 0o022)) fail('project_unsafe', '请选择由当前用户拥有且其他用户不可写的项目目录；不能选择用户主目录或个人模式数据目录。');
    if (process.platform === 'win32') windows.directory(resolved, false, false);
    return { path: resolved, name: path.basename(resolved) };
  }
  async selectProject(project) {
    await this.initialized; this._idle(); const selected = this._project(project);
    this._phase('preparing', '正在切换本机项目。');
    await this._stopSession(); this.state.project = selected; this.persisted.project = selected;
    this.activeSession = null; this.persisted.sessionId = null; this.state.sessionId = null; this.state.messages = [];
    this._saveIndex(); this._phase('idle', '已选择项目：' + selected.name); return this._snapshot();
  }
  _loadSession(id) {
    const entry = this.persisted.sessions.find(item => item.id === id);
    if (!entry) fail('session_unknown', '只能恢复此应用已记录的个人会话。');
    let value; try { value = JSON.parse(storage.readFile(path.join(this.root, 'sessions', id + '.json'), MAX_SESSION).bytes); } catch { fail('session_invalid', '会话显示历史损坏或权限不安全。'); }
    if (value.schema !== 1 || value.id !== id || value.project !== entry.project || !Array.isArray(value.messages) ||
        value.messages.some(message => !object(message) || !['user', 'assistant', 'system', 'tool'].includes(message.role) || typeof message.text !== 'string')) fail('session_invalid', '会话历史格式不符合要求。');
    this.activeSession = value; this.state.messages = value.messages; this.state.sessionId = id;
  }
  async newSession() {
    await this.initialized; this._idle(); this._phase('preparing', '正在新建会话。'); await this._stopSession();
    this.activeSession = null; this.state.messages = []; this.state.sessionId = null; this.persisted.sessionId = null;
    this._saveIndex(); this._phase('idle', '新会话已就绪。'); return this._snapshot();
  }
  async resume({ sessionId } = {}) {
    await this.initialized; this._idle();
    if (!UUID.test(sessionId || '')) fail('session_invalid', '会话标识无效。');
    const entry = this.persisted.sessions.find(item => item.id === sessionId);
    if (!entry) fail('session_unknown', '只能恢复此应用已记录的个人会话。');
    const project = this._project(entry.project); this._phase('preparing', '正在恢复会话。'); await this._stopSession(); this._loadSession(sessionId);
    this.state.project = project; this.persisted.project = project; this.persisted.sessionId = sessionId;
    this._saveIndex(); this._phase('idle', '已恢复会话显示历史；发送下一条消息将续接官方会话。'); return this._snapshot();
  }
  async send({ text: prompt } = {}) {
    await this.initialized; this._idle();
    if (typeof prompt !== 'string' || !prompt.trim() || prompt.includes('\0') || Buffer.byteLength(prompt) > MAX_PROMPT) fail('prompt_invalid', '请输入消息，且单条消息不要超过 128 KiB。');
    if (!this.state.runtime.ready || !this.selection) fail('component_missing', '请先准备个人模式。');
    if (!this.state.auth.loggedIn) fail('login_required', '请先登录本人的官方账户。');
    if (!this.state.project) fail('project_required', '请先选择项目文件夹。');
    this._project(this.state.project.path);
    if (this.activeSession && Buffer.byteLength(JSON.stringify(this.activeSession)) > MAX_SESSION - 600 * 1024) fail('session_limit', '当前会话显示历史接近容量上限，请新建会话；官方会话文件仍保留在本机。');
    if (!this.activeSession) {
      if (this.persisted.sessions.length >= 200) fail('session_count_limit', '个人模式已保存 200 个会话，请先由管理员导出并整理本机历史。');
      const id = randomUUID(), at = new Date().toISOString();
      this.activeSession = { schema: 1, id, project: this.state.project.path, title: text(prompt.trim().split('\n')[0], 64), createdAt: at, updatedAt: at, started: false, messages: [] };
      this.persisted.sessions.unshift({ id, project: this.activeSession.project, title: this.activeSession.title, updatedAt: at, started: false });
      this.persisted.sessionId = id; this.state.sessionId = id;
    }
    this._message('user', prompt); this._phase('running', '官方组件正在处理消息。需要授权的操作会在这里等待确认。');
    this._background(async signal => {
      await this._network(signal);
      if (this.process && this._proxyKey() !== this.processProxyKey) await this._stopSession();
      if (!this.process) {
        await this._verifyInstalled(this.selection); this._checkSettings(); await this._authStatus();
        this._active(signal);
        if (!this.state.auth.loggedIn) fail('login_required', '官方账户登录已失效，请重新登录。');
        const current = new ProtocolProcess(this.selection.binary, sessionArgs(this.activeSession.id, this.activeSession.started),
          { cwd: this.state.project.path, env: this.env }, this.spawn, frame => { if (this.process === current) this._frame(frame); }, result => this._exited(current, result));
        this.process = current;
        this.processProxyKey = this._proxyKey();
        await current.control({ subtype: 'initialize', hooks: null });
      }
      this._active(signal);
      this.turnHasAssistant = false; this.partial = null; this.partialTruncated = false;
      this.process.write({ type: 'user', session_id: this.activeSession.id, message: { role: 'user', content: prompt }, parent_tool_use_id: null, client_composed: true });
      this.activeSession.started = true; this._saveSession();
    });
    return this._snapshot();
  }
  _frame(frame) {
    if (this.closed) return;
    if (frame.type === 'control_request') {
      const request = frame.request, id = frame.request_id;
      if (typeof id !== 'string' || id.length > 128 || !object(request)) fail('protocol_invalid', '官方组件权限请求格式无效。');
      if (this.canceling) { this.process.reply(id, { behavior: 'deny', message: 'The user is canceling this turn.', interrupt: true }); return; }
      if (request.subtype !== 'can_use_tool' || typeof request.tool_name !== 'string' || request.tool_name.length > 128 || !object(request.input)) {
        this.process.reply(id, { behavior: 'deny', message: 'Unsupported request in Red Magic personal mode.' }); return;
      }
      if (request.tool_name === 'AskUserQuestion') {
        this.process.reply(id, { behavior: 'deny', message: 'Ask the user the question directly in the conversation and wait for their reply. This host does not submit structured question answers.' });
        return;
      }
      if (this.pendingApprovals.has(id) || this.pendingApprovals.size >= 32) fail('permission_request_invalid', '官方组件权限请求重复或超过上限。');
      const input = clone(request.input), inputText = JSON.stringify(input, null, 2);
      if (inputText.length > 128 * 1024) { this.process.reply(id, { behavior: 'deny', message: 'Tool request exceeds review limit.' }); return; }
      this.pendingApprovals.set(id, { input, toolUseId: request.tool_use_id, public: { requestId: id, toolName: text(request.tool_name, 128), inputText, description: text(request.description || request.title, 2048) } });
      this._phase('waiting_permission', '请审阅官方组件请求的操作，选择仅允许本次或拒绝。'); return;
    }
    if (frame.type === 'control_cancel_request') {
      if (!this.pendingApprovals.has(frame.request_id)) return;
      this.pendingApprovals.delete(frame.request_id);
      this._phase(this.pendingApprovals.size ? 'waiting_permission' : 'running', '权限请求已由官方组件撤回。'); return;
    }
    if (frame.type === 'system' && frame.subtype === 'init') {
      if (frame.session_id !== this.activeSession?.id || frame.permissionMode && !['default', 'manual'].includes(frame.permissionMode)) fail('session_contract_changed', '官方会话标识或权限模式与本机设置不一致，已停止。');
      return;
    }
    if (frame.type === 'stream_event' && frame.parent_tool_use_id == null) {
      const event = frame.event;
      if (event?.type === 'content_block_delta' && event.delta?.type === 'text_delta') {
        if (!this.partial) this.partial = this._message('assistant', '');
        if (!this.partialTruncated) {
          const combined = this.partial.text + String(event.delta.text || '');
          this.partial.text = displayText(combined); this.partialTruncated = combined.length > 512 * 1024;
        }
        this.turnHasAssistant = true; this._publish();
      }
      return;
    }
    if (frame.type === 'assistant' && frame.parent_tool_use_id == null) {
      const content = frame.message?.content;
      if (!Array.isArray(content)) return;
      const full = content.filter(block => block.type === 'text' && typeof block.text === 'string').map(block => block.text).join('\n');
      if (full) {
        if (this.partial) { this.partial.text = displayText(full); this.partial = null; this.partialTruncated = false; this._saveSession(); this._publish(); }
        else this._message('assistant', full);
        this.turnHasAssistant = true;
      }
      for (const block of content) if (block.type === 'tool_use') this._message('tool', '官方组件使用工具：' + text(block.name, 128));
      return;
    }
    if (frame.type === 'result') {
      if (frame.session_id && frame.session_id !== this.activeSession?.id) fail('session_contract_changed', '官方组件返回了不属于当前会话的结果。');
      this.pendingApprovals.clear(); this.partial = null;
      if (typeof frame.result === 'string' && (!this.turnHasAssistant || frame.is_error)) this._message(frame.is_error ? 'system' : 'assistant', frame.result);
      if (frame.is_error && Array.isArray(frame.errors)) this._message('system', frame.errors.filter(item => typeof item === 'string').join('\n'));
      this._saveSession();
      if (this.canceling) this._phase('canceling', '正在结束本次操作并保存会话。');
      else this._phase(frame.is_error ? 'error' : 'idle', frame.is_error ? '本次官方会话未成功完成，请查看上方消息后重试。' : '本次回复完成，可以继续对话。');
      return;
    }
    // Unknown informational frames are ignored; unknown control requests deny.
  }
  _exited(current, result) {
    if (this.process !== current) return;
    this.process = null; this.processProxyKey = null; this.pendingApprovals.clear();
    if (this.closed) return;
    if (this.state.phase === 'canceling') { this._phase('idle', '已停止本次操作；可以继续当前会话或新建会话。'); return; }
    if (BUSY.has(this.state.phase)) this._error(result.error || new PersonalError('session_exited', '官方组件在回复完成前退出，请检查登录或重新准备组件后重试。'));
    else if (result.error) this._error(result.error);
    else this._publish();
  }
  async approve({ requestId, allow } = {}) {
    await this.initialized;
    if (typeof requestId !== 'string' || typeof allow !== 'boolean' || !this.process || !this.pendingApprovals.has(requestId)) fail('approval_stale', '该权限请求已失效，请查看当前请求。');
    const request = this.pendingApprovals.get(requestId); this.pendingApprovals.delete(requestId);
    this.process.reply(requestId, allow ? { behavior: 'allow', updatedInput: request.input } : { behavior: 'deny', message: 'The user declined this operation in Red Magic.' });
    this._message('system', (allow ? '仅允许本次操作：' : '已拒绝操作：') + request.public.toolName);
    this._phase(this.pendingApprovals.size ? 'waiting_permission' : 'running', this.pendingApprovals.size ? '还有操作等待确认。' : '授权决定已交给官方组件。');
    return this._snapshot();
  }
  async _stopSession() {
    if (this.stopping) { await this.stopping; return; }
    const current = this.process; if (!current) return;
    this.process = null; this.processProxyKey = null;
    for (const id of this.pendingApprovals.keys()) { try { current.reply(id, { behavior: 'deny', message: 'The local session was closed.' }); } catch {} }
    this.pendingApprovals.clear();
    const stopping = current.stop(); this.stopping = stopping; this._publish();
    try { await stopping; } finally { if (this.stopping === stopping) this.stopping = null; this._publish(); }
  }
  async cancel() {
    if (this.canceling) return this._snapshot();
    if (this.initializing) {
      this.canceling = true; this._phase('canceling', '正在取消个人模式启动检查。'); this.initialAbort.abort();
      await this.initialized; this.canceling = false; this._phase('idle', '已取消启动检查，可以点击准备个人模式重试。'); return this._snapshot();
    }
    await this.initialized;
    if (!this.state.busy) return this._snapshot();
    this.canceling = true; this._phase('canceling', '正在停止当前操作。'); this.abort?.abort();
    if (this.loginProcess) {
      this._terminateLogin(this.loginProcess);
    }
    if (this.process) {
      const current = this.process;
      for (const id of this.pendingApprovals.keys()) { try { current.reply(id, { behavior: 'deny', message: 'The user canceled the turn.', interrupt: true }); } catch {} }
      this.pendingApprovals.clear();
      try { await current.control({ subtype: 'interrupt' }, 2000); } catch {}
      await this._stopSession();
      this.canceling = false;
      this._phase('idle', '已停止本次操作；可以续接当前会话。');
    } else if (!this.operation) { this.canceling = false; this._phase('idle', '已取消当前操作。'); }
    return this._snapshot();
  }
  async close() {
    this.closed = true; this.initialAbort.abort(); this.abort?.abort(); this.loginAddress = null;
    try { this._saveSession(); } catch {}
    if (this.loginProcess) this._terminateLogin(this.loginProcess);
    await this._stopSession();
    if (this.operation) await this.operation;
    await this.initialized;
    if (this.releaseLock) { const release = this.releaseLock; this.releaseLock = null; release(); }
  }
}
function createTestRuntime(options, dependencies) {
  // Node-only test injection. The production main process never accepts this
  // object from an IPC caller; no environment variable enables it.
  return new PersonalRuntime({ ...options, [PRIVATE_DEPS]: dependencies });
}
module.exports = { PersonalRuntime, PersonalError, createTestRuntime, ProtocolProcess, PREPARATION_STAGES,
  _test: { platformKey, officialUrl, loginUrl, manifestEntry, makeEnv, sessionArgs, parseVersion, capture, downloadOfficial } };
