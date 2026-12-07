'use strict';
// Explicit disposable acceptance: a real hash-pinned Mihomo, a loopback-only
// synthetic HTTP proxy, no production credentials, no system proxy or TUN.
const fs = require('node:fs');
const path = require('node:path');
const os = require('node:os');
const net = require('node:net');
const http = require('node:http');
const { spawn } = require('node:child_process');
const { createHash, randomBytes } = require('node:crypto');
const assert = require('node:assert/strict');
const routing = require('./routing.cjs');
const mihomo = require('./mihomo.cjs');
const binary = process.env.RED_MAGIC_MIHOMO;
const expected = process.env.RED_MAGIC_MIHOMO_SHA256;
const reportFile = process.env.RED_MAGIC_MIHOMO_REPORT;
if (!binary || !/^[a-f0-9]{64}$/u.test(expected || '') || !reportFile) throw new Error('Explicit binary, verified SHA256 and report path are required.');
const sha = bytes => createHash('sha256').update(bytes).digest('hex');
const pause = ms => new Promise(resolve => setTimeout(resolve, ms));
const report = { schema: 1, kind: 'red-magic-real-mihomo-routing-acceptance', productVersion: require('./package.json').version,
  binarySha256: expected, actualMihomoStarted: false, systemProxyModified: false, tunEnabled: false, productionCredentialsUsed: false,
  externalProxyNodeUsed: false, publicExitIpVerified: false, checks: [], status: 'running' };

async function unusedPort() {
  const server = net.createServer(); await new Promise((resolve, reject) => { server.once('error', reject); server.listen(0, '127.0.0.1', resolve); });
  const port = server.address().port; await new Promise(resolve => server.close(resolve)); return port;
}

(async () => {
  let directory, child, upstream, client; const upgraded = new Set(); let log = '', connects = 0, reloads = 0;
  try {
    const stat = fs.lstatSync(binary);
    assert.ok(stat.isFile() && !stat.isSymbolicLink() && stat.nlink === 1 && stat.size <= 128 * 1024 * 1024);
    const bytes = fs.readFileSync(binary); assert.equal(sha(bytes), expected); assert.equal(bytes.subarray(0, 4).toString('hex'), '7f454c46');
    directory = fs.mkdtempSync(path.join(os.tmpdir(), 'red-magic-native-mihomo-'));
    const privateRoot = path.join(directory, 'routing'), config = path.join(directory, 'config.yaml');
    upstream = http.createServer((_request, response) => { response.writeHead(405); response.end(); });
    upstream.on('connect', (request, socket) => {
      assert.equal(request.url, 'claude.ai:80'); connects += 1; upgraded.add(socket);
      socket.on('close', () => upgraded.delete(socket)); socket.on('error', () => {});
      socket.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      let first = true;
      socket.on('data', data => {
        if (!first) return; first = false;
        assert.match(data.toString(), /^GET \/red-magic-routing-check HTTP\/1\.1\r\n/u);
        socket.write('HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nTransfer-Encoding: chunked\r\nConnection: keep-alive\r\n\r\n10\r\nred-magic-proof!\r\n');
      });
    });
    await new Promise(resolve => upstream.listen(0, '127.0.0.1', resolve));
    const controllerPort = await unusedPort(), mixedPort = await unusedPort();
    const origin = 'http://127.0.0.1:' + controllerPort, token = randomBytes(24).toString('hex');
    const connection = { controller: origin, secret: token };
    const original = `mode: rule\nexternal-controller: 127.0.0.1:${controllerPort}\nsecret: ${token}\nmixed-port: ${mixedPort}\nallow-lan: false\nbind-address: 127.0.0.1\nipv6: false\nlog-level: warning\ntun:\n  enable: false\ndns:\n  enable: false\nproxies:\n  - name: Fixed-Loopback-Test\n    type: http\n    server: 127.0.0.1\n    port: ${upstream.address().port}\nproxy-groups:\n  - name: Claude\n    type: select\n    proxies: [Fixed-Loopback-Test]\nrules:\n  - MATCH,REJECT\n`;
    fs.writeFileSync(config, original, { mode: 0o600 });
    child = spawn(binary, ['-d', directory, '-f', config], { stdio: ['ignore', 'pipe', 'pipe'], env: { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8' } });
    child.stdout.on('data', bytes => { log = (log + bytes.toString()).slice(-65536); });
    child.stderr.on('data', bytes => { log = (log + bytes.toString()).slice(-65536); });
    let version;
    for (let attempt = 0; attempt < 30; attempt++) {
      if (child.exitCode !== null) throw new Error('Mihomo exited before control readiness');
      try { version = await mihomo.request(origin, token, 'GET', '/version'); break; } catch { await pause(150); }
    }
    assert.equal(version?.meta, true); report.actualMihomoStarted = true; report.coreVersion = version.version;
    report.checks.push('official_digest_pinned_mihomo_starts_with_loopback_only_config');
    const state = routing.controller().generate({ revision: 0, policy: 'Claude', includeShared: true });
    const manager = mihomo.manager(privateRoot);
    const preview = await manager.preview(config, state, connection);
    assert.equal(fs.readFileSync(config, 'utf8'), original); assert.equal(preview.pendingPreview.count, 42);
    const result = await manager.apply(preview.pendingPreview.id, state.revision); reloads += 1;
    assert.equal(result.transaction.status, 'applied'); assert.equal(result.transaction.runtimeRulesVerified, true);
    const runtime = await mihomo.request(origin, token, 'GET', '/configs');
    assert.equal(runtime['mixed-port'], mixedPort); assert.equal(runtime.tun.enable, false); assert.equal(runtime['allow-lan'], false);
    const live = await mihomo.request(origin, token, 'GET', '/rules');
    assert.equal(live.rules.length, 43); assert.equal(live.rules[0].payload, 'claude.ai'); assert.equal(live.rules[41].payload, 'cdn.usefathom.com');
    report.checks.push('all_42_rules_reload_into_real_core_before_original_match_rule');
    client = net.createConnection({ host: '127.0.0.1', port: mixedPort });
    let received = ''; client.on('data', bytes => { received = (received + bytes.toString()).slice(-65536); }); client.on('error', () => {});
    await new Promise((resolve, reject) => { client.once('connect', resolve); client.once('error', reject); });
    client.write('GET http://claude.ai/red-magic-routing-check HTTP/1.1\r\nHost: claude.ai\r\nConnection: keep-alive\r\n\r\n');
    for (let attempt = 0; attempt < 40 && !received.includes('red-magic-proof!'); attempt++) await pause(50);
    assert.ok(received.includes('red-magic-proof!')); assert.equal(connects, 1);
    const observed = await manager.observe(connection);
    assert.ok(observed.observation.matchedConnections >= 1); assert.equal(observed.observation.matchingPolicyChain, true);
    report.observation = observed.observation;
    report.checks.push('actual_mihomo_forwarded_matching_host_through_controlled_fixed_proxy_and_reported_chain');
    const fresh = mihomo.manager(privateRoot); assert.equal(fresh.status().transaction.runtimeRulesVerified, false);
    assert.equal((await fresh.query(connection)).transaction.status, 'applied');
    report.checks.push('new_adapter_instance_queries_saved_transaction_without_reapplying');
    client.destroy(); for (const socket of upgraded) socket.destroy();
    assert.equal((await fresh.restore(connection)).transaction.status, 'rolled_back'); reloads += 1;
    assert.equal(fs.readFileSync(config, 'utf8'), original);
    const restored = await mihomo.request(origin, token, 'GET', '/rules'); assert.equal(restored.rules.length, 1); assert.equal(restored.rules[0].proxy, 'REJECT');
    report.checks.push('original_config_and_live_rules_restored_in_real_core');
    report.sourceSha256 = Object.fromEntries(['routing.cjs', 'routing_storage.cjs', 'mihomo.cjs', 'mihomo_native_acceptance.cjs'].map(name => [name, sha(fs.readFileSync(path.join(__dirname, name)))]));
    report.status = 'passed';
  } catch (error) { report.status = 'failed'; report.error = String(error).slice(0,3000); process.exitCode = 1; }
  finally {
    if (client) client.destroy(); for (const socket of upgraded) socket.destroy();
    if (child && child.exitCode === null) { child.kill('SIGTERM'); for (let i = 0; i < 30 && child.exitCode === null; i++) await pause(100); if (child.exitCode === null) child.kill('SIGKILL'); }
    if (upstream) await new Promise(resolve => upstream.close(resolve));
    report.controlledProxyConnections = connects; report.explicitReloadOperations = reloads; report.completedAt = new Date().toISOString();
    if (directory) fs.rmSync(directory, { recursive: true, force: true });
    fs.writeFileSync(reportFile, JSON.stringify(report, null, 2) + '\n');
    if (report.status !== 'passed') fs.writeFileSync(reportFile + '.native-log.txt', log);
    console.log(JSON.stringify(report));
  }
})();
