'use strict';
// These tests exercise the JS/native command boundary with a simulated helper.
// They do not claim to execute Windows ACL or WinVerifyTrust in a Linux runner.
const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');
const crypto = require('node:crypto');
const { EventEmitter } = require('node:events');
const { PassThrough } = require('node:stream');

const SHA = 'a'.repeat(64), ACL = 'b'.repeat(64), CERT = 'c'.repeat(64);
const IMAGE = 'D:\\Users\\测试用户\\Red Magic\\cli\\claude.exe';
const good = { ok: true, schema: 1, kind: 'verified-image', acl_sha256: ACL,
  volume: 123, index: '4294967301', links: 1, sha256: SHA, bytes: 367634080,
  machine: 'x64', publisher: 'Anthropic, PBC', signer_sha256: CERT, authenticode_verified: true };
class BoundaryError extends Error {}

function fixture(options = {}) {
  const binary = Buffer.from('synthetic helper bytes for command-boundary tests only');
  const lock = { schema: 1, target: 'win32-x64',
    sha256: crypto.createHash('sha256').update(binary).digest('hex') };
  const calls = [], children = [], timers = [];
  const fakeFs = {
    lstatSync() { return { isFile: () => true, isSymbolicLink: () => false, nlink: 1, size: binary.length }; },
    readFileSync(name) { return name.endsWith('.exe') ? binary : JSON.stringify(options.lock || lock); },
  };
  const childProcess = {
    spawn(executable, args, settings) {
      calls.push({ executable, args: [...args], settings });
      const child = new EventEmitter();children.push(child);
      child.stdout = new PassThrough();child.stderr = new PassThrough();child.kills = 0;
      child.kill = () => { child.kills += 1;return true; };
      if (options.behavior) queueMicrotask(() => options.behavior(child));
      else queueMicrotask(() => {
        child.stdout.write(JSON.stringify(options.reply || good));child.emit('close', 0, null);
      });
      return child;
    },
    spawnSync(executable, args, settings) {
      calls.push({ executable, args: [...args], settings, synchronous: true });
      return { status: 0, stdout: JSON.stringify({ ok: true, acl_sha256: ACL, volume: 123,
        index: '4294967301', links: 1 }), stderr: '' };
    },
  };
  const module = { exports: {} };
  vm.runInNewContext(fs.readFileSync(path.join(__dirname, 'windows_fs.cjs'), 'utf8'), {
    module, exports: module.exports, Buffer, __dirname: 'C:\\Red Magic\\resources\\app',
    process: { platform: options.platform || 'win32', env: { SystemRoot: 'D:\\Windows',
      ANTHROPIC_API_KEY: 'must-never-cross-this-boundary', NODE_OPTIONS: 'must-not-inherit' } },
    setTimeout(callback, delay) { const timer = { callback, delay, cleared: false, unref() {} };timers.push(timer);return timer; },
    clearTimeout(timer) { timer.cleared = true; },
    require(name) {
      if (name === 'node:fs') return fakeFs;
      if (name === 'node:path') return { ...path.win32, win32: path.win32 };
      if (name === 'node:child_process') return childProcess;
      if (name === './routing.cjs') return { RoutingError: BoundaryError };
      return require(name);
    },
  });
  return { api: module.exports, calls, children, timers, fakeFs };
}

test('image validation is asynchronous, fixed-command, hash-bound and does not inherit credentials', async () => {
  const f = fixture();
  const result = await f.api.verifyBinary(IMAGE, SHA);
  assert.equal(result.bytes, 367634080);
  assert.equal(result.authenticode_verified, true);
  assert.equal(f.calls.length, 1);
  assert.equal(f.calls[0].executable, 'C:\\Red Magic\\resources\\app\\windows_fs_helper.exe');
  assert.deepEqual(f.calls[0].args, ['verify-image', IMAGE, SHA]);
  assert.equal(f.calls[0].synchronous, undefined);
  assert.equal(f.calls[0].settings.shell, false);
  assert.equal(f.calls[0].settings.windowsHide, true);
  assert.deepEqual(Object.keys(f.calls[0].settings.env), ['SystemRoot']);
  assert.equal(f.timers[0].delay, 90000);
  assert.equal(f.timers[0].cleared, true);
});

test('invalid path, extension or digest never launches the native helper', async () => {
  const f = fixture();
  for (const [file, sha] of [['relative.exe', SHA], ['\\\\server\\share\\claude.exe', SHA],
    ['C:\\claude.cmd', SHA], ['C:\\bad\nname.exe', SHA], [IMAGE, SHA.toUpperCase()], [IMAGE, '-']]) {
    await assert.rejects(f.api.verifyBinary(file, sha), BoundaryError);
  }
  assert.equal(f.calls.length, 0);
});

test('a modified or linked bundled helper is refused before native execution', async () => {
  const changed = fixture({ lock: { schema: 1, target: 'win32-x64', sha256: SHA } });
  await assert.rejects(changed.api.verifyBinary(IMAGE, SHA), BoundaryError);
  assert.equal(changed.calls.length, 0);
  for (const change of [{ nlink: 2 }, { isSymbolicLink: () => true }]) {
    const f = fixture();
    f.fakeFs.lstatSync = () => ({ isFile: () => true, isSymbolicLink: () => false,
      nlink: 1, size: 100, ...change });
    await assert.rejects(f.api.verifyBinary(IMAGE, SHA), BoundaryError);
    assert.equal(f.calls.length, 0);
  }
});

test('native verification facts are required, exact and within the separate image bound', async () => {
  for (const change of [{ schema: 2 }, { kind: 'checked-file' }, { authenticode_verified: false },
    { publisher: 'Fake Anthropic, PBC' }, { publisher: 'Anthropic PBC' }, { sha256: ACL },
    { signer_sha256: '' }, { links: 2 }, { bytes: 0 }, { bytes: 1073741825 },
    { bytes: '367634080' }, { machine: 'x86' }, { volume: -1 }, { index: '18446744073709551616' }]) {
    const f = fixture({ reply: { ...good, ...change } });
    await assert.rejects(f.api.verifyBinary(IMAGE, SHA), BoundaryError);
    assert.equal(f.calls.length, 1);
  }
});

test('fragmented JSON replies are assembled without accepting a partial success', async () => {
  const body = JSON.stringify(good);
  const f = fixture({ behavior(child) {
    for (let at = 0; at < body.length; at += 7) child.stdout.write(body.slice(at, at + 7));
    child.emit('close', 0, null);
  } });
  assert.equal((await f.api.verifyBinary(IMAGE, SHA)).sha256, SHA);
});

test('untrusted, nonzero, signaled, noisy and malformed native outcomes never fall back', async () => {
  for (const behavior of [
    child => { child.stderr.write('{"reason":"image_signature_untrusted"}');child.emit('close', 70, null); },
    child => { child.stdout.write(JSON.stringify(good));child.emit('close', 1, null); },
    child => { child.stdout.write(JSON.stringify(good));child.emit('close', 0, 'SIGTERM'); },
    child => { child.stdout.write(JSON.stringify(good));child.stderr.write('warning');child.emit('close', 0, null); },
    child => { child.stdout.write('{');child.emit('close', 0, null); },
    child => child.emit('error', new Error('arbitrary sensitive path must not escape')),
  ]) {
    const f = fixture({ behavior });
    await assert.rejects(f.api.verifyBinary(IMAGE, SHA), error => error instanceof BoundaryError &&
      !error.message.includes('arbitrary sensitive'));
    assert.equal(f.calls.length, 1);
    assert.equal(f.timers[0].cleared, true);
  }
});

test('output overflow kills the helper and refuses even a later success reply', async () => {
  const f = fixture({ behavior(child) {
    child.stdout.write('x'.repeat(16385));child.stdout.write(JSON.stringify(good));child.emit('close', 0, null);
  } });
  await assert.rejects(f.api.verifyBinary(IMAGE, SHA), BoundaryError);
  assert.equal(f.children[0].kills, 1);
});

test('a stalled trust provider times out with no retry or alternate executable', async () => {
  const f = fixture({ behavior() {} });
  const pending = f.api.verifyBinary(IMAGE, SHA);
  f.timers[0].callback();
  await assert.rejects(pending, BoundaryError);
  assert.equal(f.children[0].kills, 1);
  assert.equal(f.calls.length, 1);
});

test('a pre-canceled verification never launches or hashes the bundled helper', async () => {
  const f = fixture(), controller = new AbortController();
  controller.abort();
  f.fakeFs.lstatSync = () => { throw new Error('must not access native helper after cancellation'); };
  await assert.rejects(f.api.verifyBinary(IMAGE, SHA, { signal: controller.signal }),
    error => error.name === 'AbortError' && error.code === 'ABORT_ERR');
  assert.equal(f.calls.length, 0);
  assert.equal(f.timers.length, 0);
});

test('cancellation during verification kills immediately and ignores a later success', async () => {
  const f = fixture({ behavior() {} }), controller = new AbortController();
  const pending = f.api.verifyBinary(IMAGE, SHA, { signal: controller.signal });
  assert.equal(f.calls.length, 1);
  controller.abort();
  await assert.rejects(pending, error => error.name === 'AbortError' && error.code === 'ABORT_ERR');
  assert.equal(f.children[0].kills, 1);
  assert.equal(f.timers[0].cleared, true);
  f.children[0].stdout.write(JSON.stringify(good));f.children[0].emit('close', 0, null);
  assert.equal(f.calls.length, 1);
  assert.equal(f.children[0].kills, 1);
});

test('reply forwarding strips unknown fields and freezes public verification facts', async () => {
  const f = fixture({ reply: { ...good, private_path: 'never forward', certificate_blob: 'never forward' } });
  const value = await f.api.verifyBinary(IMAGE, SHA);
  assert.equal(value.private_path, undefined);assert.equal(value.certificate_blob, undefined);
  assert.equal(Object.isFrozen(value), true);
});

test('other operating systems cannot invoke the Windows signature helper', async () => {
  const f = fixture({ platform: 'darwin' });
  await assert.rejects(f.api.verifyBinary(IMAGE, SHA), BoundaryError);
  assert.equal(f.calls.length, 0);
});

test('small-file configuration calls retain their original action and 10 second timeout', () => {
  const f = fixture();
  f.api.file('C:\\private\\state.json');
  assert.deepEqual(f.calls[0].args, ['check-file', 'C:\\private\\state.json', 'private']);
  assert.equal(f.calls[0].synchronous, true);
  assert.equal(f.calls[0].settings.timeout, 10000);
});
