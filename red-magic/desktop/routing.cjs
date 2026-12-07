'use strict';
// Rule validation and preferences. The separate Mihomo adapter owns application.
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { isIP } = require('node:net');
const MAX_BYTES = 64 * 1024, MAX_RULES = 256;
const FORMATS = new Set(['mihomo', 'shadowrocket']);
class RoutingError extends Error {}
const fail = message => { throw new RoutingError(message); };
const clone = value => structuredClone(value);

function policyName(value) {
  if (typeof value !== 'string' || [...value].length < 1 || [...value].length > 128 || value.trim() !== value ||
      /[\p{C}\u2028\u2029,#'"\\]/u.test(value) || /^(?:DIRECT|REJECT(?:-.*)?|PASS|COMPATIBLE|GLOBAL)$/iu.test(value)) {
    fail('出口策略名称须为 1–128 字符，不含首尾空白、控制字符、逗号、引号、# 或反斜线，也不能使用内置直连／拒绝动作。');
  }
  return value;
}

function rule(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail('规则格式不受支持。');
  if (value.type === 'DOMAIN-SUFFIX') {
    if (Object.keys(value).sort().join() !== 'type,value' || typeof value.value !== 'string' || !/^[\x00-\x7f]+$/u.test(value.value)) fail('域名规则字段不受支持；请使用 ASCII 域名。');
    const domain = value.value.toLowerCase();
    const labels = domain.split('.');
    if (domain.length > 253 || labels.length < 2 || isIP(domain) !== 0 ||
        labels.some(part => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u.test(part))) fail('域名规则必须是完整的 ASCII 域名后缀。');
    return { type: 'DOMAIN-SUFFIX', value: domain };
  }
  if (value.type === 'IP-CIDR') {
    if (Object.keys(value).sort().join() !== 'no_resolve,type,value' || value.no_resolve !== true || typeof value.value !== 'string') fail('IPv4 规则必须明确包含 no-resolve。');
    const match = /^(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\.(0|[1-9]\d{0,2})\/(0|[1-9]\d?)$/u.exec(value.value);
    if (!match) fail('IPv4 网段格式不正确。');
    const octets = match.slice(1, 5).map(Number), prefix = Number(match[5]);
    if (prefix > 32 || octets.some(part => part > 255)) fail('IPv4 网段格式不正确。');
    const address = octets.reduce((result, part) => result * 256 + part, 0);
    if (address % (2 ** (32 - prefix)) !== 0) fail('IPv4 网段必须使用网络地址，不能包含主机位。');
    return { type: 'IP-CIDR', value: value.value, no_resolve: true };
  }
  fail('仅接受 DOMAIN-SUFFIX 与含 no-resolve 的 IPv4 IP-CIDR 规则。');
}

function rules(values) {
  if (!Array.isArray(values) || !values.length || values.length > MAX_RULES) fail('规则数量须为 1–256 条。');
  const seen = new Set();
  return values.map(value => {
    const next = rule(value), key = next.type + ',' + next.value;
    if (seen.has(key)) fail('片段包含重复规则，请先整理后导入。');
    seen.add(key); return next;
  });
}

function loadPreset() {
  const raw = fs.readFileSync(path.join(__dirname, 'claude-routing-preset.json'));
  if (raw.length > MAX_BYTES) fail('内置规则库大小不正确。');
  const preset = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(raw));
  if (preset.schema !== 1 || preset.id !== 'claude-qwerty-20261122' || preset.revision !== 1 ||
      preset.name !== 'Claude 专用分流' || preset.main?.length !== 36 || preset.shared?.length !== 6 ||
      preset.sources?.verified_from !== 'user-supplied-corrected-images') fail('内置规则库未通过版本和来源核验。');
  const main = rules(preset.main), shared = rules(preset.shared);
  rules([...main, ...shared]);
  if (main.filter(item => item.type === 'IP-CIDR').length !== 4 || shared.some(item => item.type !== 'DOMAIN-SUFFIX') ||
      shared.at(-1).value !== 'cdn.usefathom.com') fail('内置规则分组不正确。');
  for (const key of ['original_post', 'correction_post']) {
    const url = new URL(preset.sources[key]);
    if (url.protocol !== 'https:' || url.username || url.password) fail('内置来源地址不受支持。');
  }
  if (!Array.isArray(preset.sources.images) || preset.sources.images.length !== 2 || preset.sources.images.some(image =>
    typeof image.filename !== 'string' || image.filename.length > 200 || /[\p{C}\u2028\u2029]/u.test(image.filename) ||
    typeof image.sha256 !== 'string' || !/^[a-f0-9]{64}$/u.test(image.sha256))) fail('内置来源图片摘要不完整。');
  return { ...preset, main, shared, sha256: createHash('sha256').update(raw).digest('hex') };
}

function line(item, policy) {
  return [item.type, item.value, policy, ...(item.type === 'IP-CIDR' ? ['no-resolve'] : [])].join(',');
}

function render(values, policy, format) {
  if (!FORMATS.has(format)) fail('请选择 Mihomo 或 Shadowrocket 片段。');
  const output = rules(values).map(item => line(item, policyName(policy)));
  const comment = '# Red Magic Claude routing fragment\n# runtime_verified: false; client_applied: false\n' +
    '# Bind the policy to an existing fixed proxy; place before general rules.\n';
  return comment + (format === 'mihomo' ? 'rules:\n' + output.map(value => '  - ' + JSON.stringify(value)).join('\n') + '\n' :
    '[Rule]\n' + output.join('\n') + '\n');
}

function parseFragment(text) {
  if (typeof text !== 'string' || Buffer.byteLength(text, 'utf8') > MAX_BYTES || text.includes('\r') && /\r(?!\n)/u.test(text)) fail('片段必须是最多 64 KiB 的 UTF-8 文本。');
  const normalized = text.replace(/\r\n/gu, '\n');
  if (/[\p{C}\u2028\u2029]/u.test(normalized.replace(/\n/gu, ''))) fail('片段不能包含制表符、控制字符或隐藏换行。');
  const lines = normalized.split('\n');
  if (lines.length > 1024) fail('片段最多包含 1024 行。');
  let format = null, selectedPolicy = null, indentation = null;
  const values = [];
  for (const raw of lines) {
    if ([...raw].length > 1024) fail('片段单行不能超过 1024 字符。');
    if (!raw.replace(/ /gu, '') || raw.replace(/^ +/u, '').startsWith('#')) continue;
    let value = raw;
    if (format === null) {
      if (!['rules:', '[Rule]'].includes(raw)) fail('片段必须以 rules: 或 [Rule] 开头；不导入完整代理配置。');
      format = raw === 'rules:' ? 'mihomo' : 'shadowrocket'; continue;
    }
    if (format === 'mihomo') {
      const match = /^( *)- (.+)$/u.exec(value);
      if (!match) fail('Mihomo 片段只允许 rules 列表。');
      if (indentation === null) indentation = match[1].length;
      else if (indentation !== match[1].length) fail('Mihomo 规则列表缩进须一致。');
      value = match[2];
      if (value.startsWith('"')) {
        try { value = JSON.parse(value); } catch { fail('规则字符串不是受控 JSON 双引号格式。'); }
        if (typeof value !== 'string') fail('规则必须是文本。');
      } else if (value.startsWith("'")) {
        if (!value.endsWith("'") || value.slice(1, -1).includes("'")) fail('规则单引号格式不正确。');
        value = value.slice(1, -1);
      } else if (value.includes(': ') || value.endsWith(':')) {
        fail('不接受 YAML 映射、引用、标签或自定义配置。');
      }
    } else if (value.startsWith('- ') || value.startsWith('[') || value.startsWith('{')) {
      fail('仅接受独立 rules 列表或 [Rule] 片段。');
    }
    const parts = value.split(',');
    if (parts.some(part => part !== part.trim()) || ![3, 4].includes(parts.length)) fail('每条规则必须包含唯一出口策略，字段两端不能有空白。');
    const policy = policyName(parts[2]);
    if (selectedPolicy !== null && selectedPolicy !== policy) fail('片段包含多个出口策略；请统一为一个出口后导入。');
    selectedPolicy = policy;
    if (parts[0] === 'DOMAIN-SUFFIX' && parts.length === 3) values.push(rule({ type: parts[0], value: parts[1] }));
    else if (parts[0] === 'IP-CIDR' && parts.length === 4 && parts[3] === 'no-resolve') values.push(rule({ type: parts[0], value: parts[1], no_resolve: true }));
    else fail('只接受 DOMAIN-SUFFIX 或带 no-resolve 的 IPv4 规则；不读取节点、账户或凭据。');
    if (values.length > MAX_RULES) fail('片段最多包含 256 条规则。');
  }
  return { format, policy: selectedPolicy, rules: rules(values), runtime_verified: false };
}

function readFragment(filename) {
  if (typeof filename !== 'string' || !path.isAbsolute(filename) || !/\.(?:yaml|yml|conf|list|txt)$/iu.test(filename)) fail('请选择独立的 YAML、CONF、LIST 或 TXT 规则片段。');
  const before = fs.lstatSync(filename, { bigint: true });
  if (!before.isFile() || before.nlink !== 1n || before.size > BigInt(MAX_BYTES)) fail('规则片段必须是最多 64 KiB 的普通文件，不能是链接。');
  const fd = fs.openSync(filename, fs.constants.O_RDONLY | fs.constants.O_NOFOLLOW | fs.constants.O_NONBLOCK);
  const identity = info => ['dev', 'ino', 'size', 'mtimeNs', 'ctimeNs', 'mode', 'nlink'].map(key => String(info[key])).join(':');
  try {
    if (identity(fs.fstatSync(fd, { bigint: true })) !== identity(before)) fail('选择的片段已变化，请重新选择。');
    const raw = Buffer.alloc(MAX_BYTES + 1);
    let size = 0, count;
    while (size < raw.length && (count = fs.readSync(fd, raw, size, raw.length - size, null))) size += count;
    if (size !== Number(before.size) || size > MAX_BYTES || identity(fs.fstatSync(fd, { bigint: true })) !== identity(before) ||
        identity(fs.lstatSync(filename, { bigint: true })) !== identity(before)) fail('选择的片段已变化或超过限制。');
    return parseFragment(new TextDecoder('utf-8', { fatal: true }).decode(raw.subarray(0, size)));
  } finally { fs.closeSync(fd); }
}

function saveFragment(filename, content, format) {
  if (typeof filename !== 'string' || !path.isAbsolute(filename) ||
      !(format === 'mihomo' ? /\.ya?ml$/iu : /\.(?:conf|list|txt)$/iu).test(filename)) fail('请选择与预览格式相符的新片段文件名。');
  // Only generated content reaches this function. Never replace a live proxy configuration.
  const fd = fs.openSync(filename, fs.constants.O_WRONLY | fs.constants.O_CREAT | fs.constants.O_EXCL | fs.constants.O_NOFOLLOW, 0o600);
  try { fs.writeFileSync(fd, content, 'utf8'); fs.fsyncSync(fd); } finally { fs.closeSync(fd); }
}

function controller(preset = loadPreset(), options = {}) {
  let revision = 0, previous = null;
  const builtIn = () => ({ mode: 'builtin', main: clone(preset.main), shared: clone(preset.shared), policy: 'Claude', includeShared: true, generated: false });
  let current = builtIn();
  const storage = options.store || null;
  function validatedState(value) {
    if (!value || Object.keys(value).sort().join() !== 'generated,includeShared,main,mode,policy,shared' ||
        !['builtin', 'imported'].includes(value.mode) || typeof value.generated !== 'boolean' || typeof value.includeShared !== 'boolean' ||
        !Array.isArray(value.main) || !Array.isArray(value.shared)) fail('已保存的分流配置无效，未覆盖原文件。');
    rules([...value.main, ...value.shared]);
    return { mode: value.mode, main: value.main.map(rule), shared: value.shared.map(rule),
      policy: policyName(value.policy), includeShared: value.includeShared, generated: value.generated };
  }
  function persist(next, prior, nextRevision) {
    if (!Number.isSafeInteger(nextRevision)) fail('分流修订号超过限制。');
    if (storage) storage.save({ schema: 1, presetSha256: preset.sha256, revision: nextRevision, current: next, previous: prior });
  }
  if (storage) {
    const saved = storage.load();
    if (saved !== null) {
      if (Object.keys(saved).sort().join() !== 'current,presetSha256,previous,revision,schema' || saved.schema !== 1 ||
          !Number.isSafeInteger(saved.revision) || saved.revision < 0 || typeof saved.presetSha256 !== 'string') fail('已保存的分流版本无效，未覆盖原文件。');
      current = validatedState(saved.current); previous = saved.previous === null ? null : validatedState(saved.previous); revision = saved.revision;
      if (saved.presetSha256 === preset.sha256) {
        for (const item of [current, previous].filter(Boolean)) if (item.mode === 'builtin' &&
            (JSON.stringify(item.main) !== JSON.stringify(preset.main) || JSON.stringify(item.shared) !== JSON.stringify(preset.shared))) {
          fail('已保存的内置规则与当前来源不一致，未覆盖原文件。');
        }
      }
      if (saved.presetSha256 !== preset.sha256) {
        if (current.mode === 'builtin') current = { ...builtIn(), policy: current.policy, includeShared: current.includeShared };
        previous = null; revision += 1; persist(current, previous, revision);
      }
    } else persist(current, previous, revision);
  }
  function check(value) {
    if (!Number.isSafeInteger(value) || value !== revision) fail('规则状态已变化，请刷新面板后再操作。');
  }
  function commit(next) {
    const prior = clone(current); persist(next, prior, revision + 1);
    previous = prior; current = next; revision += 1; return snapshot();
  }
  function snapshot() {
    const selected = [...current.main, ...(current.includeShared ? current.shared : [])];
    return { ...clone(current), revision, canUndo: previous !== null, selectedCount: selected.length,
      preset: { id: preset.id, revision: preset.revision, name: preset.name, sha256: preset.sha256, sources: clone(preset.sources), mainCount: preset.main.length, sharedCount: preset.shared.length },
      outputs: current.generated ? { mihomo: render(selected, current.policy, 'mihomo'), shadowrocket: render(selected, current.policy, 'shadowrocket') } : null,
      runtime_verified: false, system_proxy_modified: false, persisted: storage !== null };
  }
  return { snapshot, check,
    generate(value) {
      if (!value || Object.keys(value).sort().join() !== 'includeShared,policy,revision') fail('生成参数不受支持。');
      check(value.revision);
      if (typeof value.includeShared !== 'boolean') fail('共享规则开关不正确。');
      const next = { ...current, policy: policyName(value.policy), includeShared: value.includeShared, generated: true };
      rules([...next.main, ...(next.includeShared ? next.shared : [])]);
      return commit(next);
    },
    imported(parsed, expected) {
      check(expected);
      const validated = rules(parsed.rules), sharedNames = new Set(preset.shared.map(item => item.type + ',' + item.value));
      return commit({ mode: 'imported', main: validated.filter(item => !sharedNames.has(item.type + ',' + item.value)),
        shared: validated.filter(item => sharedNames.has(item.type + ',' + item.value)), policy: policyName(parsed.policy), includeShared: true, generated: false });
    },
    reset(expected) { check(expected); return commit({ ...builtIn(), policy: current.policy }); },
    undo(expected) {
      check(expected); if (!previous) fail('没有可撤回的更改。');
      persist(previous, null, revision + 1); current = previous; previous = null; revision += 1; return snapshot();
    },
    output(value) {
      if (!value || Object.keys(value).sort().join() !== 'format,revision' || !FORMATS.has(value.format)) fail('导出参数不受支持。');
      check(value.revision);
      if (!current.generated) fail('请先生成并核对配置预览。');
      return snapshot().outputs[value.format];
    },
  };
}

module.exports = { RoutingError, MAX_BYTES, MAX_RULES, policyName, rule, rules, loadPreset, render, parseFragment, readFragment, saveFragment, controller };
