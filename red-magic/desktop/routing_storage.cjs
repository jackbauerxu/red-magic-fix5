'use strict';
// Persistent routing preferences are separate from ephemeral web credentials.
const fs = require('node:fs');
const path = require('node:path');
const { createHash, randomUUID } = require('node:crypto');
const { RoutingError } = require('./routing.cjs');
const windows = require('./windows_fs.cjs');
const MAX_STATE = 128 * 1024;
const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const fail = () => { throw new RoutingError('本地分流存储不完整、权限不安全或已被其他进程修改。请先检查该用户的 Red Magic 分流目录。'); };
const owner = info => typeof process.getuid !== 'function' || info.uid === process.getuid();

function directory(root, create = false) {
  if (typeof root !== 'string' || !path.isAbsolute(root)) fail();
  if (windows.isWindows) { windows.directory(root, create); return root; }
  if (create && !fs.existsSync(root)) fs.mkdirSync(root, { mode: 0o700 });
  const stat = fs.lstatSync(root);
  if (!stat.isDirectory() || stat.isSymbolicLink() || !owner(stat) || (stat.mode & 0o077)) fail();
  // Do not follow a symlink in a selected persistence path.
  let part = root;
  while (part !== path.dirname(part)) {
    if (fs.lstatSync(part).isSymbolicLink()) fail();
    part = path.dirname(part);
  }
  return root;
}

function readFile(file, maximum = MAX_STATE, privateOnly = true) {
  const windowsSecurity = windows.isWindows ? windows.file(file, privateOnly) : null;
  const stat = fs.lstatSync(file, { bigint: true });
  const identity = item => ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'mode', 'nlink'].map(key => String(item[key])).join(':');
  if (!stat.isFile() || stat.nlink !== 1n || stat.size > BigInt(maximum) ||
      typeof process.getuid === 'function' && stat.uid !== BigInt(process.getuid()) || !windows.isWindows && privateOnly && (stat.mode & 0o077n)) fail();
  const fd = fs.openSync(file, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  try {
    if (identity(stat) !== identity(fs.fstatSync(fd, { bigint: true }))) fail();
    const bytes = Buffer.alloc(maximum + 1); let count = 0, size;
    while (count < bytes.length && (size = fs.readSync(fd, bytes, count, bytes.length - count, null))) count += size;
    if (count !== Number(stat.size) || count > maximum || identity(stat) !== identity(fs.fstatSync(fd, { bigint: true })) ||
        identity(stat) !== identity(fs.lstatSync(file, { bigint: true }))) fail();
    if (windows.isWindows && windows.file(file, privateOnly).acl_sha256 !== windowsSecurity.acl_sha256) fail();
    return { bytes: bytes.subarray(0, count), sha256: hash(bytes.subarray(0, count)), stat, ...(windowsSecurity ? { windowsSecurity } : {}) };
  } finally { fs.closeSync(fd); }
}

function atomicFile(root, name, bytes, expectedHash) {
  directory(root);
  if (!/^[a-zA-Z0-9][a-zA-Z0-9._-]{0,100}$/u.test(name) || !Buffer.isBuffer(bytes) || bytes.length > 2 * 1024 * 1024) fail();
  const target = path.join(root, name), lock = path.join(root, '.routing-write.lock');
  const fd = fs.openSync(lock, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  const stage = path.join(root, '.routing-stage-' + randomUUID());
  let stageCreated = false;
  try {
    const existing = fs.existsSync(target) ? readFile(target, 2 * 1024 * 1024) : null;
    if (expectedHash !== undefined && (existing?.sha256 ?? null) !== expectedHash) fail();
    const output = fs.openSync(stage, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
    stageCreated = true;
    try { fs.writeFileSync(output, bytes); fs.fsyncSync(output); } finally { fs.closeSync(output); }
    if (windows.isWindows) windows.replace(stage, target, existing?.sha256 ?? null, hash(bytes));
    else {
      fs.renameSync(stage, target);
      const parent = fs.openSync(root, fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
      try { fs.fsyncSync(parent); } finally { fs.closeSync(parent); }
    }
    stageCreated = false;
    return hash(bytes);
  } finally {
    if (stageCreated && fs.existsSync(stage)) fs.unlinkSync(stage);
    fs.closeSync(fd); fs.unlinkSync(lock);
  }
}

function sessionDirectory(root) {
  if (!windows.isWindows) fail();
  directory(root);
  const sessions = path.join(root, 'sessions');
  windows.directory(sessions, true);
  const session = path.join(sessions, 'session-' + randomUUID());
  windows.directory(session, true);
  return session;
}

function store(root) {
  directory(root, true);
  let currentHash = null;
  return {
    root,
    load() {
      const target = path.join(root, 'routing-state.json');
      if (!fs.existsSync(target)) { currentHash = null; return null; }
      const data = readFile(target); currentHash = data.sha256;
      try { return JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(data.bytes)); } catch { fail(); }
    },
    save(value) {
      const bytes = Buffer.from(JSON.stringify(value) + '\n');
      if (bytes.length > MAX_STATE) fail();
      currentHash = atomicFile(root, 'routing-state.json', bytes, currentHash);
    },
  };
}

function operationLock(root) {
  directory(root);
  const file = path.join(root, 'mihomo-operation.lock');
  if (fs.existsSync(file)) {
    const existing = readFile(file, 1024);
    let record; try { record = JSON.parse(existing.bytes); } catch { fail(); }
    if (!Number.isSafeInteger(record.pid) || record.pid < 1) fail();
    let alive = true;
    try { process.kill(record.pid, 0); } catch (error) { if (error.code === 'ESRCH') alive = false; }
    if (alive) throw new RoutingError('另一个 Red Magic 进程正在操作本机代理，请等待其完成后再查询。');
    if (readFile(file, 1024).sha256 !== existing.sha256) fail();
    fs.unlinkSync(file);
  }
  const fd = fs.openSync(file, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  const identity = fs.fstatSync(fd);
  try { fs.writeFileSync(fd, JSON.stringify({ pid: process.pid, id: randomUUID() }) + '\n'); fs.fsyncSync(fd); }
  catch (error) { fs.closeSync(fd); fs.unlinkSync(file); throw error; }
  return () => {
    try {
      const current = fs.lstatSync(file);
      if (current.dev !== identity.dev || current.ino !== identity.ino || !current.isFile()) fail();
      fs.unlinkSync(file);
    } finally { fs.closeSync(fd); }
  };
}

module.exports = { directory, readFile, atomicFile, hash, store, operationLock, sessionDirectory };
