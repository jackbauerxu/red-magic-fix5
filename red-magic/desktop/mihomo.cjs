'use strict';
// Explicit local-controller transactions. No proxy process or system proxy is started.
const fs = require('node:fs');
const path = require('node:path');
const http = require('node:http');
const { randomUUID } = require('node:crypto');
const routing = require('./routing.cjs');
const storage = require('./routing_storage.cjs');
const windows = require('./windows_fs.cjs');
const MAX_CONFIG = 1024 * 1024, MAX_RESPONSE = 4 * 1024 * 1024;
const BEGIN = '  # Red Magic managed Claude rules begin';
const END = '  # Red Magic managed Claude rules end';
const fail = message => { throw new routing.RoutingError(message); };
const canonicalType = value => String(value).toLowerCase().replace(/[^a-z0-9]/gu, '');

function endpoint(value) {
  if (typeof value !== 'string' || !/^http:\/\/(?:127\.0\.0\.1|\[::1\]):[1-9][0-9]{0,4}$/u.test(value)) {
    fail('控制器仅接受 http://127.0.0.1:端口 或 http://[::1]:端口，不接受远端地址、路径或凭据。');
  }
  const url = new URL(value);
  if (Number(url.port) < 1 || Number(url.port) > 65535) fail('控制器端口无效。');
  return url.origin;
}
function secret(value) {
  if (typeof value !== 'string' || value.length > 4096 || /[\p{C}\u2028\u2029]/u.test(value)) fail('控制器密钥格式无效。');
  return value;
}

function request(origin, token, method, route, body) {
  endpoint(origin); secret(token);
  if (!((method === 'GET' && ['/version', '/configs', '/proxies', '/rules', '/connections'].includes(route)) ||
        method === 'PUT' && route === '/configs?force=true')) fail('控制器操作不受支持。');
  const url = new URL(origin), payload = body === undefined ? null : Buffer.from(JSON.stringify(body));
  return new Promise((resolve, reject) => {
    let finished = false;
    const done = (error, result) => { if (finished) return; finished = true; clearTimeout(deadline); error ? reject(error) : resolve(result); };
    const req = http.request({ hostname: url.hostname.replace(/^\[|\]$/gu, ''), port: Number(url.port), method, path: route,
      agent: false, headers: { Accept: 'application/json', ...(token ? { Authorization: 'Bearer ' + token } : {}),
        ...(payload ? { 'Content-Type': 'application/json', 'Content-Length': payload.length } : {}) } }, res => {
      const chunks = []; let bytes = 0;
      res.on('data', chunk => {
        bytes += chunk.length;
        if (bytes > MAX_RESPONSE) { res.destroy(); done(new routing.RoutingError('控制器响应超过限制，未把响应内容显示到界面。')); }
        else chunks.push(chunk);
      });
      res.on('error', () => done(new routing.RoutingError('控制器响应中断；请查询已有操作结果。')));
      res.on('end', () => {
        if (res.statusCode < 200 || res.statusCode >= 300) return done(new routing.RoutingError('控制器拒绝请求或返回重定向。请核对内核状态和密钥。'));
        if (!bytes) return done(null, null);
        try { done(null, JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)))); }
        catch { done(new routing.RoutingError('控制器响应不是受支持的 JSON。')); }
      });
    });
    const deadline = setTimeout(() => { req.destroy(); done(new routing.RoutingError('控制器响应超时；请查询已有操作结果。')); }, 8000);
    req.on('error', () => done(new routing.RoutingError('无法连接本机控制器，请先启动 Mihomo 并检查监听地址。')));
    if (payload) req.write(payload);
    req.end();
  });
}

function scalar(text) {
  const value = text.trim();
  if (value.startsWith('"')) {
    try { return JSON.parse(value); } catch { fail('配置标量不受支持，请使用普通字符串、布尔值或整数。'); }
  }
  if (value.startsWith("'")) {
    if (!/^'(?:[^']|'')*'$/u.test(value)) fail('配置字符串格式不受支持。');
    return value.slice(1, -1).replace(/''/gu, "'");
  }
  const bare = value.replace(/ +#.*$/u, '').trimEnd();
  if (/[\[\]{}&*!|>]/u.test(bare)) fail('当前配置使用复杂 YAML。请将活动配置转换为普通单文档 YAML 或 JSON，再重新选择。');
  if (bare === 'true') return true;
  if (bare === 'false') return false;
  if (/^(?:0|[1-9]\d*)$/u.test(bare)) return Number(bare);
  return bare;
}

function parseConfig(bytes) {
  if (!Buffer.isBuffer(bytes) || bytes.length > MAX_CONFIG) fail('活动配置最多为 1 MiB。');
  let text;
  try { text = new TextDecoder('utf-8', { fatal: true }).decode(bytes); } catch { fail('活动配置必须是 UTF-8 文本。'); }
  if (/[\p{C}\u2028\u2029]/u.test(text.replace(/\r?\n/gu, ''))) fail('活动配置含不支持的控制字符或制表符。');
  if (text.trimStart().startsWith('{')) {
    let value; try { value = JSON.parse(text); } catch { fail('活动 JSON 配置无效。'); }
    if (!value || Array.isArray(value) || typeof value !== 'object' || !Array.isArray(value.rules) ||
        value.rules.length > 20000 || value.rules.some(row => typeof row !== 'string')) fail('活动 JSON 配置须包含 rules 字符串数组。');
    return { format: 'json', value, rules: value.rules, text };
  }
  const lines = text.replace(/\r\n/gu, '\n').split('\n'), fields = new Map();
  if (lines.some(row => /^(?:---|\.\.\.|%|\s*<<:)/u.test(row) || /(?:^|\s)[&*][A-Za-z0-9_-]+/u.test(row) || /!!/u.test(row))) {
    fail('当前配置使用多文档、YAML 引用或标签。请导出展开引用后的单文档配置，再重新选择。');
  }
  for (let i = 0; i < lines.length; i++) {
    const row = lines[i];
    if (!row.trim() || row.trimStart().startsWith('#') || row.startsWith(' ') || row.startsWith('- ')) continue;
    const match = /^([a-zA-Z][a-zA-Z0-9_-]*):(.*)$/u.exec(row);
    if (!match || fields.has(match[1])) fail('活动 YAML 顶层须使用唯一的普通键名；无法安全编辑该配置。');
    fields.set(match[1], { index: i, raw: match[2] });
  }
  const section = fields.get('rules');
  if (!section || section.raw.trim() && !section.raw.trim().startsWith('#')) fail('请将活动配置的 rules 改为普通多行列表后重新选择。');
  const next = [...fields.values()].filter(item => item.index > section.index).map(item => item.index);
  const end = next.length ? Math.min(...next) : lines.length;
  const existing = []; let managed = false, seenManaged = false;
  for (const row of lines.slice(section.index + 1, end)) {
    if (row === BEGIN) { if (managed || seenManaged) fail('活动配置的 Red Magic 标记重复。'); managed = true; seenManaged = true; continue; }
    if (row === END) { if (!managed) fail('活动配置的 Red Magic 标记不完整。'); managed = false; continue; }
    if (!row.trim() || row.trimStart().startsWith('#')) continue;
    const match = /^ *- +(.+)$/u.exec(row);
    if (!match) fail('rules 内存在复杂结构。请转换为单行规则列表后重新选择。');
    const item = scalar(match[1]);
    if (typeof item !== 'string' || item.length > 8192) fail('活动规则须为单行文本。');
    existing.push(item);
  }
  if (managed) fail('活动配置的 Red Magic 标记不完整。');
  const value = {};
  for (const key of ['mode', 'external-controller', 'secret', 'port', 'mixed-port', 'socks-port', 'redir-port', 'tproxy-port', 'allow-lan', 'ipv6']) {
    if (fields.has(key)) value[key] = scalar(fields.get(key).raw);
  }
  if (fields.has('tun')) {
    const item = fields.get('tun');
    if (item.raw.trim() && !item.raw.trim().startsWith('#')) fail('tun 须为普通映射，无法安全核对内联 TUN 配置。');
    const last = [...fields.values()].filter(row => row.index > item.index).map(row => row.index);
    const block = lines.slice(item.index + 1, last.length ? Math.min(...last) : lines.length);
    const enables = block.filter(row => /^ +enable:/u.test(row));
    if (enables.length > 1) fail('TUN 开关重复，未修改配置。');
    value.tun = { enable: enables.length ? scalar(enables[0].replace(/^ +enable:/u, '')) : false };
  }
  return { format: 'yaml', value, rules: existing, lines, start: section.index, end, text };
}

function mergedConfig(parsed, values, policy) {
  const generated = routing.parseFragment(routing.render(values, policy, 'mihomo')).rules.map(row =>
    [row.type, row.value, policy, ...(row.no_resolve ? ['no-resolve'] : [])].join(','));
  const keys = new Set(values.map(row => row.type + ',' + row.value));
  const existing = parsed.rules.filter(row => !keys.has(row.split(',').slice(0, 2).join(',')));
  let result;
  if (parsed.format === 'json') result = JSON.stringify({ ...parsed.value, rules: [...generated, ...existing] }, null, 2) + '\n';
  else result = [...parsed.lines.slice(0, parsed.start + 1), BEGIN,
    ...generated.map(row => '  - ' + JSON.stringify(row)), END,
    ...existing.map(row => '  - ' + JSON.stringify(row)), ...parsed.lines.slice(parsed.end)].join('\n');
  if (Buffer.byteLength(result) > MAX_CONFIG) fail('合并后的活动配置超过 1 MiB。');
  return Buffer.from(result);
}

function ruleIdentity(row) {
  if (!row || typeof row !== 'object' || typeof row.type !== 'string' || typeof row.payload !== 'string' || typeof row.proxy !== 'string') fail('内核规则回读格式不受支持。');
  return [canonicalType(row.type), row.payload, row.proxy];
}
function ruleIdentities(rows) {
  if (!Array.isArray(rows) || rows.length > 20000) fail('内核规则回读数量不受支持。');
  return rows.map(ruleIdentity);
}
function configRuleIdentity(text) {
  const parts = text.split(',');
  if (parts.length < 2 || parts.length > 4 || parts.some(part => part.trim() !== part)) fail('活动配置含复杂逻辑规则，无法与内核核对；请使用展开后的普通规则配置。');
  const type = canonicalType(parts[0]);
  return type === 'match' ? [type, '', parts[1]] : [type, parts[1], parts[2]];
}

function fixedChain(proxies, policy) {
  if (!proxies || typeof proxies !== 'object' || Array.isArray(proxies)) fail('内核代理信息格式不受支持。');
  const chain = []; let name = routing.policyName(policy);
  for (let depth = 0; depth < 16; depth++) {
    if (chain.includes(name)) fail('出口策略存在循环。');
    const proxy = Object.hasOwn(proxies, name) ? proxies[name] : null;
    if (!proxy || typeof proxy.type !== 'string') fail('所选出口策略在当前内核中不存在。');
    chain.push(name);
    if (proxy.type === 'Selector') {
      if (typeof proxy.now !== 'string' || !Array.isArray(proxy.all) || !proxy.all.includes(proxy.now)) fail('出口选择器尚未固定到可用节点。');
      name = routing.policyName(proxy.now); continue;
    }
    const protocols = new Set(['shadowsocks', 'shadowsocksr', 'snell', 'socks5', 'http', 'vmess', 'vless', 'trojan', 'hysteria', 'hysteria2', 'tuic', 'wireguard', 'ssh', 'mieru', 'anytls']);
    if (!protocols.has(canonicalType(proxy.type)) || Array.isArray(proxy.all) || proxy['dialer-proxy']) fail('请把出口策略绑定到受支持的固定代理节点；自动切换、负载均衡、链式、直连及未知节点类型不能通过本次检查。');
    return chain;
  }
  fail('出口策略层级超过限制。');
}

async function inspect(origin, token) {
  const version = await request(origin, token, 'GET', '/version');
  if (!version || typeof version.version !== 'string' || version.version.length > 128 || version.meta !== true) fail('此适配器仅支持带 Meta 标识的 Mihomo 内核，请核对控制器。');
  const config = await request(origin, token, 'GET', '/configs');
  if (!config || String(config.mode).toLowerCase() !== 'rule') fail('请先在代理客户端切换为规则模式，再预览应用。');
  const proxies = await request(origin, token, 'GET', '/proxies');
  const rules = await request(origin, token, 'GET', '/rules');
  return { version: version.version, config, proxies: proxies?.proxies, rules: ruleIdentities(rules?.rules) };
}

function validateBinding(parsed, current, origin, token) {
  const value = parsed.value;
  const url = new URL(origin);
  if (String(value.mode).toLowerCase() !== 'rule' || value['external-controller'] !== url.host || (value.secret ?? '') !== token) {
    fail('所选文件的规则模式、控制器地址或密钥与当前连接不一致。请选择该内核正在使用的活动配置。');
  }
  for (const key of ['port', 'mixed-port', 'socks-port', 'redir-port', 'tproxy-port']) {
    if (!Number.isSafeInteger(value[key] ?? 0) || (value[key] ?? 0) !== (current.config[key] ?? 0)) fail('所选配置与内核的代理监听端口不同，未修改配置。');
  }
  for (const key of ['allow-lan', 'ipv6']) {
    if (typeof (value[key] ?? false) !== 'boolean' || (value[key] ?? false) !== (current.config[key] ?? false)) fail('所选配置与内核的网络开关不同，未修改配置。');
  }
  if (typeof (value.tun?.enable ?? false) !== 'boolean' || (value.tun?.enable ?? false) !== (current.config.tun?.enable ?? false)) fail('所选配置与内核的 TUN 开关不同，未修改配置。');
  if (JSON.stringify(parsed.rules.map(configRuleIdentity)) !== JSON.stringify(current.rules)) fail('所选配置规则与内核运行规则不同，请先在原客户端保存当前配置再重试。');
}

function safeConfig(file) {
  if (typeof file !== 'string' || !path.isAbsolute(file) || !/\.(?:ya?ml|json)$/iu.test(file)) fail('请选择当前 Mihomo 正在使用的 YAML 或 JSON 配置文件。');
  if (windows.isWindows) {
    windows.directory(path.dirname(file), false, false);
    return storage.readFile(file, MAX_CONFIG, false);
  }
  const parent = fs.lstatSync(path.dirname(file));
  if (!parent.isDirectory() || parent.isSymbolicLink() || parent.mode & 0o022 || typeof process.getuid === 'function' && parent.uid !== process.getuid()) fail('活动配置目录须由当前用户拥有，且不能允许其他用户写入。');
  if (fs.realpathSync(path.dirname(file)) !== path.dirname(file)) fail('活动配置路径不能穿过符号链接。');
  const data = storage.readFile(file, MAX_CONFIG, false);
  if (data.stat.mode & 0o022n) fail('活动配置不能允许其他用户写入。');
  return data;
}
function replaceConfig(file, bytes, expected) {
  const before = safeConfig(file);
  if (before.sha256 !== expected) fail('活动配置已被其他程序修改，未覆盖新内容。');
  const stage = path.join(path.dirname(file), '.red-magic-config-' + randomUUID());
  if (windows.isWindows) windows.createFile(stage, file, expected);
  let fd = fs.openSync(stage, fs.constants.O_WRONLY | (windows.isWindows ? 0 : fs.constants.O_CREAT | fs.constants.O_EXCL) | fs.constants.O_NOFOLLOW, 0o600);
  try {
    fs.writeFileSync(fd, bytes);
    // Preserve the selected file's read permissions; do not break an existing
    // group-readable service config when applying or restoring its bytes.
    if (!windows.isWindows) fs.fchmodSync(fd, Number(before.stat.mode & 0o777n));
    fs.fsyncSync(fd);
    if (safeConfig(file).sha256 !== expected) fail('活动配置已变化，未覆盖。');
    if (windows.isWindows) {
      fs.closeSync(fd); fd = null;
      windows.replace(stage, file, expected, storage.hash(bytes), before.windowsSecurity.acl_sha256);
    } else {
      fs.renameSync(stage, file);
      const directory = fs.openSync(path.dirname(file), fs.constants.O_RDONLY | fs.constants.O_DIRECTORY | fs.constants.O_NOFOLLOW);
      try { fs.fsyncSync(directory); } finally { fs.closeSync(directory); }
    }
  } finally { if (fd !== null) fs.closeSync(fd); if (fs.existsSync(stage)) fs.unlinkSync(stage); }
}

function manager(root) {
  storage.directory(root, true);
  let prepared = null, busy = false, token = '', origin = '', latest = null, liveVerified = false;
  const transactionFile = path.join(root, 'mihomo-transaction.json');
  function save(row) {
    storage.atomicFile(root, 'mihomo-transaction.json', Buffer.from(JSON.stringify(row) + '\n'));
    latest = row;
  }
  function load() {
    if (!fs.existsSync(transactionFile)) return null;
    const row = JSON.parse(storage.readFile(transactionFile, 2 * 1024 * 1024).bytes);
    if (row.schema !== 1 || !/^[a-f0-9-]{36}$/u.test(row.id) || !['prepared', 'file_written', 'applied', 'rolled_back', 'recovery_required'].includes(row.status) ||
        typeof row.file !== 'string' || typeof row.origin !== 'string' || !/^[a-f0-9]{64}$/u.test(row.beforeHash) || !/^[a-f0-9]{64}$/u.test(row.afterHash) ||
        !Array.isArray(row.beforeRules) || !Array.isArray(row.afterRules) || !Array.isArray(row.expectedRules)) fail('本机代理事务记录无效，未执行恢复。');
    endpoint(row.origin); routing.policyName(row.policy);
    return row;
  }
  latest = load();
  function status() {
    return { configured: Boolean(origin), pendingPreview: prepared ? { id: prepared.id, count: prepared.count, policy: prepared.policy,
      controller: prepared.origin, configFile: path.basename(prepared.file), coreVersion: prepared.version, chain: prepared.chain } : null,
      transaction: latest ? { id: latest.id, status: latest.status, controller: latest.origin, configFile: path.basename(latest.file),
        policy: latest.policy, count: latest.count, updatedAt: latest.updatedAt, runtimeRulesVerified: liveVerified && latest.status === 'applied',
        recoveryRequired: ['prepared', 'file_written', 'recovery_required'].includes(latest.status), fixedExitVerified: false } : null,
      fixedExitVerified: false, systemProxyModified: false, proxyCoreStarted: false };
  }
  const touch = (row, state) => ({ ...row, status: state, updatedAt: new Date().toISOString() });
  function credentials(value) {
    if (!value || Object.keys(value).sort().join() !== 'controller,secret') fail('控制器连接参数不受支持。');
    origin = endpoint(value.controller); token = secret(value.secret); prepared = null; liveVerified = false;
  }
  function expectedState(row, current) {
    return JSON.stringify(current.rules) === JSON.stringify(row.afterRules) &&
      JSON.stringify(fixedChain(current.proxies, row.policy)) === JSON.stringify(row.chain);
  }
  async function rollback(row, current) {
    const config = safeConfig(row.file);
    const backup = storage.readFile(path.join(root, row.id + '.before'), MAX_CONFIG);
    if (backup.sha256 !== row.beforeHash) fail('原始配置备份摘要不匹配，已停止回滚。');
    if (config.sha256 === row.afterHash) replaceConfig(row.file, backup.bytes, row.afterHash);
    else if (config.sha256 !== row.beforeHash) fail('活动配置已被另一个程序修改，需人工核对后恢复。');
    if (JSON.stringify(current.rules) !== JSON.stringify(row.beforeRules)) {
      await request(origin, token, 'PUT', '/configs?force=true', { path: row.file, payload: '' });
    }
    const restored = await inspect(origin, token);
    if (JSON.stringify(restored.rules) !== JSON.stringify(row.beforeRules) || safeConfig(row.file).sha256 !== row.beforeHash) fail('回滚结果未能核实，请保留备份并人工检查原客户端。');
    save(touch(row, 'rolled_back')); return status();
  }
  return {
    status,
    async preview(file, state, connection) {
      if (busy) fail('本机代理操作尚未结束，请查询当前结果。');
      if (latest && ['prepared', 'file_written', 'recovery_required'].includes(latest.status)) fail('存在未确认的代理事务。请连接同一控制器并查询或恢复原操作。');
      if (!state.generated) fail('请先生成并核对分流规则。');
      credentials(connection); busy = true;
      try {
        const selected = safeConfig(file), parsed = parseConfig(selected.bytes);
        const current = await inspect(origin, token); validateBinding(parsed, current, origin, token);
        const values = [...state.main, ...(state.includeShared ? state.shared : [])], chain = fixedChain(current.proxies, state.policy);
        const after = mergedConfig(parsed, values, state.policy);
        if (safeConfig(file).sha256 !== selected.sha256) fail('预览期间活动配置已变化，请重新选择。');
        prepared = { schema: 1, id: randomUUID(), file, origin, revision: state.revision, policy: state.policy, count: values.length,
          beforeHash: selected.sha256, afterHash: storage.hash(after), before: selected.bytes, after, beforeRules: current.rules,
          afterRules: parseConfig(after).rules.map(configRuleIdentity), expectedRules: values.map(row => [canonicalType(row.type), row.value, state.policy]), chain, version: current.version, expiresAt: Date.now() + 5 * 60 * 1000 };
        return status();
      } finally { busy = false; }
    },
    invalidate() { prepared = null; },
    async apply(id, revision, verify = () => {}) {
      if (busy || !prepared || id !== prepared.id || revision !== prepared.revision || prepared.expiresAt < Date.now()) fail('应用预览已失效，请重新检查配置。');
      const unlock = storage.operationLock(root);
      try {
        latest = load();
        if (latest && ['prepared', 'file_written', 'recovery_required'].includes(latest.status)) fail('存在未确认的原事务，请先查询或恢复。');
      } catch (error) { unlock(); throw error; }
      const preview = prepared; prepared = null; busy = true;
      let row = null;
      try {
        const current = await inspect(origin, token);
        verify();
        if (safeConfig(preview.file).sha256 !== preview.beforeHash || JSON.stringify(current.rules) !== JSON.stringify(preview.beforeRules) ||
            JSON.stringify(fixedChain(current.proxies, preview.policy)) !== JSON.stringify(preview.chain) || current.version !== preview.version) fail('内核或活动配置在预览后发生变化，请重新预览。');
        if (fs.readdirSync(root).filter(name => name.endsWith('.before')).length >= 32) fail('已保留 32 份代理原配置备份，请管理员核验并整理旧备份后重试。');
        storage.atomicFile(root, preview.id + '.before', preview.before, null);
        row = { schema: 1, id: preview.id, file: preview.file, origin: preview.origin, policy: preview.policy, count: preview.count,
          beforeHash: preview.beforeHash, afterHash: preview.afterHash, beforeRules: preview.beforeRules, afterRules: preview.afterRules, expectedRules: preview.expectedRules,
          chain: preview.chain, version: preview.version, status: 'prepared', updatedAt: new Date().toISOString() };
        save(row);
        replaceConfig(row.file, preview.after, row.beforeHash); save(touch(row, 'file_written'));
        let reloadError = null;
        try { await request(origin, token, 'PUT', '/configs?force=true', { path: row.file, payload: '' }); } catch (error) { reloadError = error; }
        let result;
        try { result = await inspect(origin, token); } catch { save(touch(row, 'recovery_required')); fail('应用结果未能确认。未重复发送加载请求；请查询原事务。'); }
        if (expectedState(row, result) && safeConfig(row.file).sha256 === row.afterHash) { liveVerified = true; save(touch(row, 'applied')); return status(); }
        try { await rollback(row, result); } catch { save(touch(row, 'recovery_required')); fail('应用未通过验证，自动回滚也未能确认。请查询原事务并恢复原配置。'); }
        fail(reloadError ? '内核拒绝应用，已核实恢复原配置。' : '分流回读或固定策略验证未通过，已核实恢复原配置。');
      } catch (error) {
        if (row && latest?.status === 'prepared') save(touch(row, 'recovery_required'));
        throw error;
      } finally { busy = false; unlock(); }
    },
    async query(connection) {
      if (busy) fail('操作仍在进行，请稍后查询。');
      credentials(connection); const unlock = storage.operationLock(root); busy = true;
      try {
        latest = load();
        if (latest && origin !== latest.origin) fail('请连接原事务的同一本机控制器。');
        const current = await inspect(origin, token);
        if (latest) {
          const config = safeConfig(latest.file);
          if (config.sha256 === latest.afterHash && expectedState(latest, current)) { liveVerified = true; save(touch(latest, 'applied')); }
          else if (config.sha256 === latest.beforeHash && JSON.stringify(current.rules) === JSON.stringify(latest.beforeRules)) save(touch(latest, 'rolled_back'));
          else save(touch(latest, 'recovery_required'));
        }
        return { ...status(), coreVersion: current.version, queryOnly: true };
      } finally { busy = false; unlock(); }
    },
    async restore(connection) {
      if (busy || !latest) fail('没有可以恢复的本机代理事务。');
      credentials(connection);
      if (origin !== latest.origin) fail('只能向原事务的同一本机控制器恢复配置。');
      const unlock = storage.operationLock(root);
      busy = true; let selected = false;
      try {
        const currentRecord = load();
        if (currentRecord?.id !== latest.id) fail('另一个客户端已提交新事务，请先查询新结果。');
        latest = currentRecord; selected = true;
        const current = await inspect(origin, token); return await rollback(latest, current);
      }
      catch (error) { if (selected) save(touch(latest, 'recovery_required')); throw error; }
      finally { busy = false; unlock(); }
    },
    async observe(connection) {
      if (busy || !latest || latest.status !== 'applied') fail('请先完成本机分流应用并核实结果。');
      credentials(connection);
      if (origin !== latest.origin) fail('请连接已应用规则的同一本机控制器。');
      busy = true;
      try {
        const current = await inspect(origin, token);
        if (!expectedState(latest, current) || safeConfig(latest.file).sha256 !== latest.afterHash) fail('规则或策略已经变化，请先查询当前事务。');
        liveVerified = true;
        const body = await request(origin, token, 'GET', '/connections');
        if (!Array.isArray(body?.connections) || body.connections.length > 20000) fail('连接观察数据超出支持范围。');
        const wanted = new Set(latest.expectedRules.map(row => row[0] + ',' + row[1]));
        const matches = body.connections.filter(item => wanted.has(canonicalType(item.rule) + ',' + item.rulePayload));
        const consistent = matches.every(item => Array.isArray(item.chains) && item.chains[0] === latest.chain.at(-1) && latest.chain.every(name => item.chains.includes(name)));
        return { ...status(), observation: { matchedConnections: matches.length, matchingPolicyChain: matches.length > 0 && consistent,
          expectedChain: latest.chain, observedAt: new Date().toISOString(), publicExitIpVerified: false,
          scope: 'active_connections_reported_by_local_mihomo_only' } };
      } finally { busy = false; }
    },
  };
}

module.exports = { endpoint, request, parseConfig, mergedConfig, fixedChain, ruleIdentities, validateBinding, manager };
