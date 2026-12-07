'use strict';
// Fixed native Win32 boundary. No shell, PowerShell, execution-policy changes,
// caller-selected executable or web-page native bridge.
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { spawn, spawnSync } = require('node:child_process');
const { RoutingError } = require('./routing.cjs');
const isWindows = process.platform === 'win32';
const HEX = /^[a-f0-9]{64}$/u;
const MAX_IMAGE_BYTES = 1024 * 1024 * 1024;
const IMAGE_TIMEOUT_MS = 90000;
const fail = () => { throw new RoutingError('Windows 本地目录的所有者、访问权限或文件状态未通过检查。请使用当前用户的私有目录；没有跳过权限检查或修改系统执行策略。'); };

function windowsPath(value) {
  if (typeof value !== 'string' || value.length > 32760 || !/^[a-zA-Z]:\\/u.test(value) ||
      !path.win32.isAbsolute(value) || /[\x00-\x1f]/u.test(value)) fail();
  return value;
}
function digest(value, absent = false) {
  if (typeof value !== 'string' || !(HEX.test(value) || absent && value === '-')) fail();
  return value;
}
function executable() {
  const binary = path.join(__dirname, 'windows_fs_helper.exe');
  const lockPath = path.join(__dirname, 'windows_fs_helper.sha256.json');
  const stat = fs.lstatSync(binary), lockStat = fs.lstatSync(lockPath);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.nlink !== 1 || stat.size > 2 * 1024 * 1024 ||
      !lockStat.isFile() || lockStat.isSymbolicLink() || lockStat.size > 4096) fail();
  let lock;
  try { lock = JSON.parse(fs.readFileSync(lockPath, 'utf8')); } catch { fail(); }
  if (lock.schema !== 1 || lock.target !== 'win32-x64' || !HEX.test(lock.sha256 || '') ||
      createHash('sha256').update(fs.readFileSync(binary)).digest('hex') !== lock.sha256) fail();
  return binary;
}
function run(args) {
  if (!isWindows) fail();
  let result;
  try { result = spawnSync(executable(), args, { shell: false, windowsHide: true, encoding: 'utf8',
    timeout: 10000, maxBuffer: 16384, env: { SystemRoot: process.env.SystemRoot || 'C:\\Windows' } }); }
  catch { fail(); }
  if (result.error || result.status !== 0 || result.signal || result.stderr?.trim()) fail();
  let value;
  try { value = JSON.parse(result.stdout); } catch { fail(); }
  if (value?.ok !== true || !HEX.test(value.acl_sha256 || '') || !/^[0-9]+$/u.test(value.index || '') ||
      !Number.isSafeInteger(value.volume) || !Number.isSafeInteger(value.links) || value.links < 1) fail();
  return value;
}
function directory(root, create = false, privateOnly = true) {
  windowsPath(root);
  return create ? run(['ensure-dir', root]) : run(['check-dir', root, privateOnly ? 'private' : 'writable']);
}
function file(filePath, privateOnly = true) {
  return run(['check-file', windowsPath(filePath), privateOnly ? 'private' : 'writable']);
}
function createFile(filePath, reference = null, expected = null) {
  return run(['create-file', windowsPath(filePath), reference === null ? '-' : windowsPath(reference),
    reference === null ? '-' : digest(expected)]);
}
function replace(stage, target, oldHash, newHash, aclHash = null) {
  windowsPath(stage); windowsPath(target);
  if (path.win32.dirname(stage).toLowerCase() !== path.win32.dirname(target).toLowerCase()) fail();
  return run([aclHash === null ? 'replace-private' : 'replace-config', stage, target,
    oldHash === null ? '-' : digest(oldHash), digest(newHash), aclHash === null ? '-' : digest(aclHash)]);
}
function imageFailure() {
  return new RoutingError('Windows 官方 Claude Code 的文件权限、校验值或 Anthropic 发布者签名未通过验证，或验证超时。请检查网络后重新准备；没有启用未验证的程序。');
}
function imageAbort() {
  const error = new RoutingError('已取消 Windows 官方客户端签名验证。');
  error.name = 'AbortError';error.code = 'ABORT_ERR';return error;
}
/* Large downloaded executables have their own fixed action and size bound.
 * The existing synchronous configuration operations retain their 2 MiB limit.
 * Signature validation can contact Windows trust services, so it must not block
 * Electron's main event loop with spawnSync. */
async function verifyBinary(filePath, expectedSha256, { signal } = {}) {
  if (signal !== undefined && (!signal || typeof signal.aborted !== 'boolean' ||
      typeof signal.addEventListener !== 'function' || typeof signal.removeEventListener !== 'function')) throw imageFailure();
  if (signal?.aborted) throw imageAbort();
  windowsPath(filePath);digest(expectedSha256);
  if (!isWindows || !/\.exe$/iu.test(filePath)) throw imageFailure();
  const output = await new Promise((resolve, reject) => {
    let child;
    try {
      child = spawn(executable(), ['verify-image', filePath, expectedSha256], {
        shell: false, windowsHide: true, stdio: ['ignore', 'pipe', 'pipe'],
        env: { SystemRoot: process.env.SystemRoot || 'C:\\Windows' },
      });
    } catch { reject(imageFailure()); return; }
    let finished = false, stdout = '', stderr = '', bytes = 0;
    const finish = (error, value) => {
      if (finished) return;
      finished = true;clearTimeout(timer);
      signal?.removeEventListener('abort', onAbort);
      if (error) reject(error === 'aborted' ? imageAbort() : imageFailure()); else resolve(value);
    };
    const stop = () => { try { child.kill(); } catch {} };
    const onAbort = () => { stop();finish('aborted'); };
    const timer = setTimeout(() => { stop();finish(true); }, IMAGE_TIMEOUT_MS);
    timer.unref?.();
    child.once('error', () => finish(true));
    if (!child.stdout || !child.stderr) { stop();finish(true); return; }
    child.stdout.setEncoding('utf8');child.stderr.setEncoding('utf8');
    child.stdout.once('error', () => { stop();finish(true); });
    child.stderr.once('error', () => { stop();finish(true); });
    const append = (value, error) => {
      if (finished) return;
      bytes += Buffer.byteLength(value, 'utf8');
      if (bytes > 16384) { stop();finish(true); return; }
      if (error) stderr += value; else stdout += value;
    };
    child.stdout.on('data', value => append(value, false));
    child.stderr.on('data', value => append(value, true));
    child.once('close', (code, signal) => finish(code !== 0 || !!signal || !!stderr.trim(), stdout));
    signal?.addEventListener('abort', onAbort, { once: true });
    // A caller can cancel between the initial check and listener installation.
    if (signal?.aborted) onAbort();
  });
  if (signal?.aborted) throw imageAbort();
  let value;
  try { value = JSON.parse(output); } catch { throw imageFailure(); }
  if (value?.ok !== true || value.schema !== 1 || value.kind !== 'verified-image' ||
      value.authenticode_verified !== true || value.publisher !== 'Anthropic, PBC' ||
      value.sha256 !== expectedSha256 || !HEX.test(value.signer_sha256 || '') ||
      !HEX.test(value.acl_sha256 || '') || !/^[0-9]{1,20}$/u.test(value.index || '') ||
      BigInt(value.index) > 18446744073709551615n ||
      !Number.isSafeInteger(value.volume) || value.volume < 0 || value.volume > 0xffffffff || value.links !== 1 ||
      !Number.isSafeInteger(value.bytes) || value.bytes <= 0 || value.bytes > MAX_IMAGE_BYTES ||
      !['x64', 'arm64'].includes(value.machine)) throw imageFailure();
  // Only public verification facts cross this boundary; never forward arbitrary
  // helper fields, local paths, certificate blobs or Windows error diagnostics.
  return Object.freeze({ ok: true, schema: 1, kind: 'verified-image',
    acl_sha256: value.acl_sha256, volume: value.volume, index: value.index, links: 1,
    sha256: value.sha256, bytes: value.bytes, machine: value.machine,
    publisher: value.publisher, signer_sha256: value.signer_sha256, authenticode_verified: true });
}
module.exports = { isWindows, directory, file, createFile, replace, verifyBinary };
