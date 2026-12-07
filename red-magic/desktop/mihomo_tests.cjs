'use strict';
const test = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const http = require('node:http');
const routing = require('./routing.cjs');
const storage = require('./routing_storage.cjs');
const mihomo = require('./mihomo.cjs');
const temporary = () => fs.mkdtempSync(path.join(os.tmpdir(), 'red-magic-mihomo-contract-'));
const generated = () => routing.controller().generate({ revision: 0, policy: 'Claude', includeShared: true });
const canonical = value => value.toLowerCase().replace(/[^a-z0-9]/gu, '');
const asRows = values => values.map(value => { const parts = value.split(','); return {
  type: parts[0], payload: canonical(parts[0]) === 'match' ? '' : parts[1], proxy: canonical(parts[0]) === 'match' ? parts[1] : parts[2],
}; });

async function fixture() {
  const directory = temporary(), stateRoot = path.join(directory, 'private'), config = path.join(directory, 'config.yaml');
  const token = 'SYNTHETIC_CONTROLLER_SECRET';
  const runtime = { mode: 'rule', 'mixed-port': 17879, port: 0, 'socks-port': 0, 'redir-port': 0, 'tproxy-port': 0,
    'allow-lan': false, ipv6: false, tun: { enable: false } };
  const proxies = { Claude: { type: 'Selector', now: 'Fixed', all: ['Fixed'] }, Fixed: { type: 'Shadowsocks' } };
  const calls = []; let currentRules = asRows(['MATCH,DIRECT']), reload = 'normal', unavailable = false, origin;
  const server = http.createServer((request, response) => {
    calls.push({ method: request.method, url: request.url });
    if (request.headers.authorization !== 'Bearer ' + token) { response.writeHead(401); response.end(); return; }
    if (request.method === 'GET') {
      if (unavailable) { response.writeHead(503); response.end(); return; }
      const data = { '/version': { meta: true, version: 'controlled-http-fixture' }, '/configs': runtime,
        '/proxies': { proxies }, '/rules': { rules: currentRules },
        '/connections': { connections: [{ rule: 'DomainSuffix', rulePayload: 'claude.ai', chains: ['Fixed', 'Claude'],
          metadata: { host: 'claude.ai', sourceIP: 'SYNTHETIC_PRIVATE_IP' } }, { rule: 'Match', rulePayload: '', chains: ['DIRECT'], metadata: { host: 'UNRELATED_PRIVATE_HOST' } }] } }[request.url];
      response.writeHead(data ? 200 : 404, { 'Content-Type': 'application/json' }); response.end(JSON.stringify(data || {})); return;
    }
    if (request.method !== 'PUT' || request.url !== '/configs?force=true') { response.writeHead(405); response.end(); return; }
    let body = ''; request.on('data', chunk => { body += chunk; }); request.on('end', () => {
      const value = JSON.parse(body);
      assert.equal(value.path, config); assert.equal(value.payload, '');
      if (reload === 'reject') { response.writeHead(400); response.end('SYNTHETIC_PRIVATE_ERROR'); return; }
      currentRules = asRows(mihomo.parseConfig(fs.readFileSync(config)).rules);
      if (reload === 'wrong-rules' && currentRules.length > 1) currentRules = currentRules.slice(1);
      if (reload === 'disconnect') { response.destroy(); return; }
      if (reload === 'unavailable') unavailable = true;
      response.writeHead(204); response.end();
    });
  });
  await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  origin = 'http://127.0.0.1:' + server.address().port;
  const base = `# Private fixture configuration\nmode: rule\nexternal-controller: ${new URL(origin).host}\nsecret: ${token}\nmixed-port: 17879\nallow-lan: false\nipv6: false\ntun:\n  enable: false\nproxies:\n  - name: Fixed\n    type: ss\n    server: not-a-real-proxy.example\n    password: SYNTHETIC_NODE_PASSWORD\nproxy-groups:\n  - name: Claude\n    type: select\n    proxies: [Fixed]\nrules:\n  - MATCH,DIRECT\n`;
  fs.writeFileSync(config, base, { mode: 0o600 });
  return { directory, stateRoot, config, base, calls, proxies, runtime, connection: { controller: origin, secret: token },
    setReload(value) { reload = value; }, available() { unavailable = false; },
    async close() { await new Promise(resolve => server.close(resolve)); fs.rmSync(directory, { recursive: true, force: true }); } };
}

test('private routing choices survive a fresh controller with revisions and undo; concurrent writers cannot overwrite', () => {
  const root = temporary();
  try {
    const first = routing.controller(undefined, { store: storage.store(root) });
    const state = first.generate({ revision: 0, policy: '固定出口', includeShared: false });
    const second = routing.controller(undefined, { store: storage.store(root) });
    assert.deepEqual(second.snapshot(), state); assert.equal(state.persisted, true);
    assert.equal(fs.statSync(path.join(root, 'routing-state.json')).mode & 0o777, 0o600);
    second.undo(state.revision);
    assert.throws(() => first.generate({ revision: state.revision, policy: 'Stale', includeShared: true }), routing.RoutingError);
    assert.equal(routing.controller(undefined, { store: storage.store(root) }).snapshot().policy, 'Claude');
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('private storage refuses symlinks, broad permissions, hard links and malformed saved state', () => {
  const root = temporary();
  try {
    const state = path.join(root, 'routing-state.json'); fs.writeFileSync(state, '{}', { mode: 0o600 });
    assert.throws(() => routing.controller(undefined, { store: storage.store(root) }));
    fs.chmodSync(state, 0o644); assert.throws(() => storage.store(root).load());
    fs.chmodSync(state, 0o600); fs.linkSync(state, path.join(root, 'hard')); assert.throws(() => storage.store(root).load());
    fs.unlinkSync(path.join(root, 'hard')); fs.unlinkSync(state); fs.symlinkSync('/etc/hosts', state); assert.throws(() => storage.store(root).load());
    fs.chmodSync(root, 0o755); assert.throws(() => storage.store(root));
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('persistent built-in labels cannot attest a manually altered ruleset and live operation locks exclude another manager', () => {
  const root = temporary();
  try {
    routing.controller(undefined, { store: storage.store(root) });
    const file = path.join(root, 'routing-state.json');
    const value = JSON.parse(fs.readFileSync(file)); value.current.main[0].value = 'changed.example';
    fs.writeFileSync(file, JSON.stringify(value));
    assert.throws(() => routing.controller(undefined, { store: storage.store(root) }), /内置规则与当前来源不一致/u);
    const unlock = storage.operationLock(root);
    assert.throws(() => storage.operationLock(root), /另一个/u);
    unlock(); const next = storage.operationLock(root); next();
  } finally { fs.rmSync(root, { recursive: true, force: true }); }
});

test('Mihomo endpoint rejects remote hosts, aliases, paths, credentials and zero ports', () => {
  assert.equal(mihomo.endpoint('http://127.0.0.1:9090'), 'http://127.0.0.1:9090');
  assert.equal(mihomo.endpoint('http://[::1]:9090'), 'http://[::1]:9090');
  for (const value of ['http://localhost:9090', 'http://127.1:9090', 'http://127.0.0.1:9090/', 'http://127.0.0.1:0',
    'http://127.0.0.1:65536', 'https://127.0.0.1:9090', 'http://127.0.0.1:9090?token=secret', 'http://u:p@127.0.0.1:9090', 'http://remote.example:9090']) assert.throws(() => mihomo.endpoint(value));
});

test('configuration merger preserves unrelated settings, replaces matching rules without duplicates and rejects ambiguous YAML', () => {
  const input = Buffer.from('mode: rule\nexternal-controller: 127.0.0.1:9090\nproxies:\n  - name: Fixed\n    password: DO_NOT_EXPOSE\nrules:\n  - DOMAIN-SUFFIX,claude.ai,Old\n  - MATCH,DIRECT\nprofile:\n  store-selected: true\n');
  const values = [...routing.loadPreset().main, ...routing.loadPreset().shared];
  const once = mihomo.mergedConfig(mihomo.parseConfig(input), values, 'Claude');
  const twice = mihomo.mergedConfig(mihomo.parseConfig(once), values, 'Claude');
  assert.equal(once.toString(), twice.toString()); assert.equal(mihomo.parseConfig(once).rules.length, 43);
  assert.ok(once.toString().includes('    password: DO_NOT_EXPOSE\n'));
  assert.ok(once.toString().includes('profile:\n  store-selected: true\n'));
  for (const value of ['rules: []\n', 'rules:\n  - MATCH,DIRECT\nrules:\n  - MATCH,DIRECT\n', '---\nrules:\n - MATCH,DIRECT\n',
    'group: &a\n  x: y\nrules:\n  - MATCH,DIRECT\n', 'rules:\n  # Red Magic managed Claude rules begin\n  - MATCH,DIRECT\n']) {
    assert.throws(() => mihomo.parseConfig(Buffer.from(value)), routing.RoutingError);
  }
  const json = { mode: 'rule', rules: ['MATCH,DIRECT'], proxies: [{ name: 'Fixed', password: 'PRIVATE' }] };
  const output = JSON.parse(mihomo.mergedConfig(mihomo.parseConfig(Buffer.from(JSON.stringify(json))), values, 'Claude'));
  assert.equal(output.proxies[0].password, 'PRIVATE'); assert.equal(output.rules.length, 43);
});

test('fixed strategy rejects automatic switch, direct fallback, cycles and missing nodes', () => {
  assert.deepEqual(mihomo.fixedChain({ Claude: { type: 'Selector', all: ['Fixed'], now: 'Fixed' }, Fixed: { type: 'Trojan' } }, 'Claude'), ['Claude', 'Fixed']);
  for (const proxy of [{ type: 'URLTest', fixed: 'Fixed' }, { type: 'DIRECT' }, { type: 'Fallback' }, { type: 'LoadBalance' }, { type: 'Trojan', 'dialer-proxy': 'Other' },
    { type: 'Selector', now: 'Claude', all: ['Claude'] }]) assert.throws(() => mihomo.fixedChain({ Claude: proxy }, 'Claude'));
});

test('real loopback controller apply is one PUT, persists exact config, exposes no secrets, and fresh process only queries', async () => {
  const fx = await fixture();
  try {
    const state = generated(), manager = mihomo.manager(fx.stateRoot);
    fs.chmodSync(fx.config, 0o640);
    const preview = await manager.preview(fx.config, state, fx.connection);
    assert.equal(fx.calls.filter(row => row.method === 'PUT').length, 0); assert.equal(fs.readFileSync(fx.config, 'utf8'), fx.base);
    const applied = await manager.apply(preview.pendingPreview.id, state.revision);
    assert.equal(applied.transaction.status, 'applied'); assert.equal(applied.transaction.runtimeRulesVerified, true);
    assert.equal(applied.fixedExitVerified, false); assert.equal(mihomo.parseConfig(fs.readFileSync(fx.config)).rules.length, 43);
    assert.equal(fs.statSync(fx.config).mode & 0o777, 0o640);
    await assert.rejects(manager.apply(preview.pendingPreview.id, state.revision));
    assert.equal(fx.calls.filter(row => row.method === 'PUT').length, 1);
    const saved = new TextDecoder().decode(storage.readFile(path.join(fx.stateRoot, 'mihomo-transaction.json')).bytes);
    assert.ok(!saved.includes(fx.connection.secret)); assert.ok(!JSON.stringify(applied).includes('SYNTHETIC_NODE_PASSWORD'));
    const fresh = mihomo.manager(fx.stateRoot); assert.equal(fresh.status().transaction.runtimeRulesVerified, false);
    const queried = await fresh.query(fx.connection); assert.equal(queried.transaction.runtimeRulesVerified, true);
    assert.equal(fx.calls.filter(row => row.method === 'PUT').length, 1);
    const observed = await fresh.observe(fx.connection); assert.equal(observed.observation.matchedConnections, 1); assert.equal(observed.observation.matchingPolicyChain, true);
    assert.ok(!JSON.stringify(observed).includes('SYNTHETIC_PRIVATE_IP')); assert.ok(!JSON.stringify(observed).includes('UNRELATED_PRIVATE_HOST'));
    assert.equal((await fresh.restore(fx.connection)).transaction.status, 'rolled_back'); assert.equal(fs.readFileSync(fx.config, 'utf8'), fx.base);
    assert.equal(fs.statSync(fx.config).mode & 0o777, 0o640);
    assert.equal(fx.calls.filter(row => row.method === 'PUT').length, 2);
  } finally { await fx.close(); }
});

test('controller failure restores original disk bytes and does not expose upstream error bodies', async () => {
  const fx = await fixture();
  try {
    const manager = mihomo.manager(fx.stateRoot), state = generated();
    const preview = await manager.preview(fx.config, state, fx.connection); fx.setReload('reject');
    await assert.rejects(manager.apply(preview.pendingPreview.id, state.revision), error => /已核实恢复/u.test(error.message) && !error.message.includes('PRIVATE'));
    assert.equal(fs.readFileSync(fx.config, 'utf8'), fx.base); assert.equal(manager.status().transaction.status, 'rolled_back');
    assert.equal(fx.calls.filter(row => row.method === 'PUT').length, 1);
  } finally { await fx.close(); }
});

test('bad rule readback rolls back disk and runtime to the previous full rule set', async () => {
  const fx = await fixture();
  try {
    const manager = mihomo.manager(fx.stateRoot), state = generated();
    const preview = await manager.preview(fx.config, state, fx.connection); fx.setReload('wrong-rules');
    await assert.rejects(manager.apply(preview.pendingPreview.id, state.revision), /已核实恢复/u);
    assert.equal(manager.status().transaction.status, 'rolled_back'); assert.equal(fs.readFileSync(fx.config, 'utf8'), fx.base);
    assert.equal(fx.calls.filter(row => row.method === 'PUT').length, 2);
  } finally { await fx.close(); }
});

test('lost PUT response is resolved by readback without a repeated mutation', async () => {
  const fx = await fixture();
  try {
    const manager = mihomo.manager(fx.stateRoot), state = generated();
    const preview = await manager.preview(fx.config, state, fx.connection); fx.setReload('disconnect');
    assert.equal((await manager.apply(preview.pendingPreview.id, state.revision)).transaction.status, 'applied');
    assert.equal(fx.calls.filter(row => row.method === 'PUT').length, 1);
  } finally { await fx.close(); }
});

test('unconfirmed reload remains durable recovery-required and restart/query never replay PUT', async () => {
  const fx = await fixture();
  try {
    const manager = mihomo.manager(fx.stateRoot), state = generated();
    const preview = await manager.preview(fx.config, state, fx.connection); fx.setReload('unavailable');
    await assert.rejects(manager.apply(preview.pendingPreview.id, state.revision), /未重复发送/u);
    const fresh = mihomo.manager(fx.stateRoot); assert.equal(fresh.status().transaction.recoveryRequired, true);
    await assert.rejects(fresh.query(fx.connection)); assert.equal(fx.calls.filter(row => row.method === 'PUT').length, 1);
    fx.available(); assert.equal((await fresh.query(fx.connection)).transaction.status, 'applied');
    assert.equal(fx.calls.filter(row => row.method === 'PUT').length, 1);
  } finally { await fx.close(); }
});

test('stale config or revision validation aborts before writing config or contacting reload', async () => {
  const fx = await fixture();
  try {
    const manager = mihomo.manager(fx.stateRoot), state = generated();
    let preview = await manager.preview(fx.config, state, fx.connection);
    await assert.rejects(manager.apply(preview.pendingPreview.id, state.revision, () => { throw new routing.RoutingError('revision changed'); }));
    assert.equal(fs.readFileSync(fx.config, 'utf8'), fx.base);
    preview = await manager.preview(fx.config, state, fx.connection); fs.appendFileSync(fx.config, '# user edit\n');
    await assert.rejects(manager.apply(preview.pendingPreview.id, state.revision));
    assert.equal(fs.readFileSync(fx.config, 'utf8'), fx.base + '# user edit\n'); assert.equal(fx.calls.filter(row => row.method === 'PUT').length, 0);
  } finally { await fx.close(); }
});

test('config/controller mismatches cannot enable TUN, change listener ports, or replace another live ruleset', async () => {
  const fx = await fixture();
  try {
    const manager = mihomo.manager(fx.stateRoot), state = generated();
    for (const replacement of [fx.base.replace('enable: false', 'enable: true'), fx.base.replace('mixed-port: 17879', 'mixed-port: 12345'),
      fx.base.replace('MATCH,DIRECT', 'MATCH,Claude'), fx.base.replace('mode: rule', 'mode: global')]) {
      fs.writeFileSync(fx.config, replacement); await assert.rejects(manager.preview(fx.config, state, fx.connection));
      assert.equal(fs.readFileSync(fx.config, 'utf8'), replacement);
    }
    assert.equal(fx.calls.filter(row => row.method === 'PUT').length, 0);
  } finally { await fx.close(); }
});
