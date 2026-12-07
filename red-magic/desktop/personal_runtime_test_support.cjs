'use strict';
// Trusted Node test harness only, deliberately not exported by preload.
const fs = require('node:fs');
const path = require('node:path');
const { spawn } = require('node:child_process');
const { createHash } = require('node:crypto');
const { createTestRuntime } = require('./personal_runtime.cjs');
function createFixtureRuntime(options, fixtureOptions = {}) {
  const cli = fs.readFileSync(path.join(__dirname, 'personal_runtime_fixture.cjs'));
  const sha256 = createHash('sha256').update(cli).digest('hex');
  return createTestRuntime(options, {
    env: fixtureOptions.inheritedEnv || process.env,
    monotonicNow: fixtureOptions.monotonicNow,
    spawn(executable, args, spawnOptions) {
      fixtureOptions.onSpawn?.({ executable, args, options: spawnOptions });
      return spawn(process.execPath, [executable, ...args], { ...spawnOptions,
        env: { ...spawnOptions.env, ...(fixtureOptions.env || {}) } });
    },
    verifyBinary: async (selection, signal) => { await fixtureOptions.onVerify?.(selection, signal); return true; },
    async prepareApplication({ stateRoot, platform }) {
      const version = fixtureOptions.env?.REDMAGIC_FIXTURE_VERSION || '2.1.323';
      const directory = path.join(stateRoot, 'versions', version + '-' + platform + '-' + sha256.slice(0, 16));
      if (!fs.existsSync(directory)) fs.mkdirSync(directory, { mode: 0o700 });
      const binary = path.join(directory, 'claude');
      if (!fs.existsSync(binary)) fs.writeFileSync(binary, cli, { mode: 0o500 });
      return { version, platform, binary, sha256, size: cli.length, signatureMethod: 'test_fixture_only' };
    },
  });
}
// Exercise the real metadata/download/cache/activation path, without bypassing
// _install via prepareApplication. Publisher validation is explicitly a stub;
// every CLI check still runs a real fixture subprocess and SHA checks are real.
function createDownloadFixtureRuntime(options, fixtureOptions = {}) {
  const cli = fs.readFileSync(path.join(__dirname, 'personal_runtime_fixture.cjs'));
  const sha256 = createHash('sha256').update(cli).digest('hex');
  const platform = fixtureOptions.platform || 'darwin-arm64';
  return createTestRuntime(options, {
    platform: platform.split('-')[0], arch: platform.split('-')[1],
    env: fixtureOptions.inheritedEnv || process.env,
    monotonicNow: fixtureOptions.monotonicNow,
    async downloadOfficial(url, downloadOptions) {
      const version = fixtureOptions.version || '2.1.323';
      fixtureOptions.onDownload?.({ url, options: downloadOptions });
      if (url.endsWith('/latest')) return Buffer.from(version);
      if (url.endsWith('/manifest.json')) return Buffer.from(JSON.stringify({ version,
        platforms: { [platform]: { binary: 'claude', checksum: sha256, size: cli.length } } }));
      if (!url.endsWith('/' + platform + '/claude')) throw new Error('Unexpected synthetic release URL');
      fs.writeFileSync(downloadOptions.destination, cli, { flag: 'wx', mode: 0o600 });
      return { size: cli.length, sha256 };
    },
    verifyBinary: async (selection, signal) => { await fixtureOptions.onVerify?.(selection, signal); return true; },
    spawn(executable, args, spawnOptions) {
      fixtureOptions.onSpawn?.({ executable, args, options: spawnOptions });
      if (fixtureOptions.authStatusNull && args.includes('status')) return spawn(process.execPath,
        ['-e', 'process.stdout.write("null\\n");process.exitCode=1'], spawnOptions);
      const version = path.basename(path.dirname(executable)).match(/^([0-9]+\.[0-9]+\.[0-9]+)-/)?.[1] || fixtureOptions.version || '2.1.323';
      return spawn(process.execPath, [executable, ...args], { ...spawnOptions,
        env: { ...spawnOptions.env, REDMAGIC_FIXTURE_VERSION: version, ...(fixtureOptions.env || {}) } });
    },
  });
}
async function waitFor(runtime, predicate, timeout = 10000) {
  const start = Date.now();
  while (Date.now() - start < timeout) {
    const state = await runtime.status(); if (predicate(state)) return state;
    await new Promise(resolve => setTimeout(resolve, 20));
  }
  throw new Error('Fixture condition timed out: ' + JSON.stringify(await runtime.status()));
}
module.exports = { createFixtureRuntime, createDownloadFixtureRuntime, waitFor };
