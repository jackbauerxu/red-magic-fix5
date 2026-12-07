'use strict';
// TEST ONLY: copied into a disposable Electron app by the acceptance driver.
// The production package does not load this file or expose these diagnostics.
const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const electron = require('electron');
const config = JSON.parse(fs.readFileSync(path.join(__dirname, 'acceptance-config.json'), 'utf8'));
const { createFixtureRuntime } = require('./personal_runtime_test_support.cjs');

const diagnostics = {
  schema: 1, fixtureOnly: true, productionDirectory: config.desktopDirectory,
  runtimeModule: require.resolve(path.join(config.desktopDirectory, 'personal_runtime.cjs')),
  spawns: [], verifications: 0, openedOfficialPages: [], phases: [], streamSamples: [],
  closeCalls: 0, closeCompleted: false, sourceSha256: {}, constructedWindows: [], preloadErrors: [],
};
for (const name of config.runtimeFiles) {
  diagnostics.sourceSha256[name] = createHash('sha256').update(fs.readFileSync(path.join(config.desktopDirectory, name))).digest('hex');
}
const recordClose = () => fs.writeFileSync(config.closeReceipt,
  JSON.stringify({ closeCalls: diagnostics.closeCalls, closeCompleted: diagnostics.closeCompleted,
    childPidAtClose: diagnostics.childPidAtClose || null, closeError: diagnostics.closeError || null }) + '\n', { mode: 0o600 });
let runtime;
runtime = createFixtureRuntime({
  stateRoot: config.personalDirectory,
  openExternal: async value => {
    // No browser launch or account request: record only the fixed fixture route.
    const url = new URL(value);
    diagnostics.openedOfficialPages.push({ origin: url.origin, pathname: url.pathname });
  },
  onState: state => {
    if (diagnostics.phases.at(-1) !== state.phase) diagnostics.phases.push(state.phase);
    const last = [...state.messages].reverse().find(message => message.role === 'assistant');
    if (last && diagnostics.streamSamples.at(-1)?.text !== last.text && diagnostics.streamSamples.length < 200) {
      diagnostics.streamSamples.push({ id: last.id, text: last.text, phase: state.phase });
    }
  },
}, {
  // Only this trusted test adapter runs the fixture JS with Electron's Node mode.
  // Real client subprocesses do not receive this variable from the renderer.
  env: { ELECTRON_RUN_AS_NODE: '1' },
  onSpawn: item => diagnostics.spawns.push({ executable: item.executable, args: item.args,
    cwd: item.options.cwd, shell: item.options.shell, windowsHide: item.options.windowsHide }),
  onVerify: () => { diagnostics.verifications += 1; },
});
const originalClose = runtime.close.bind(runtime);
runtime.close = async () => {
  diagnostics.closeCalls += 1;
  diagnostics.childPidAtClose = runtime.process?.child?.pid || runtime.loginProcess?.pid || null;
  recordClose();
  try { await originalClose(); diagnostics.closeCompleted = true; }
  catch (error) { diagnostics.closeError = String(error).slice(0, 1000); throw error; }
  finally { recordClose(); }
};
// Visible only to Playwright's privileged Electron main-process test context.
globalThis.__redMagicPersonalAcceptance = { runtime, diagnostics, application: null };
// Observe the arguments actually supplied by production main, then forward the
// original object unchanged to Electron. getLastWebPreferences is an internal
// observation API and may omit the BrowserWindow preload on newer releases.
const observedBrowserWindow = new Proxy(electron.BrowserWindow, {
  construct(Target, args) {
    const options = args[0] || {}, prefs = options.webPreferences || {};
    const window = Reflect.construct(Target, args);
    diagnostics.constructedWindows.push({ windowId: window.id, webContentsId: window.webContents.id,
      preferenceKeys: Object.keys(prefs), preload: prefs.preload || null,
      preloadSha256: typeof prefs.preload === 'string' ? createHash('sha256').update(fs.readFileSync(prefs.preload)).digest('hex') : null,
      sandbox: prefs.sandbox, contextIsolation: prefs.contextIsolation, nodeIntegration: prefs.nodeIntegration });
    window.webContents.on('preload-error', (_event, file, error) => {
      diagnostics.preloadErrors.push({ file, message: String(error?.message || error).slice(0, 1000) });
    });
    return window;
  },
});
const observedElectron = { app: electron.app, BrowserWindow: observedBrowserWindow, session: electron.session,
  protocol: electron.protocol, ipcMain: electron.ipcMain, Menu: electron.Menu,
  dialog: electron.dialog, clipboard: electron.clipboard, shell: electron.shell };
require(path.join(config.desktopDirectory, 'main.cjs')).start(observedElectron, {
  personalRuntime: runtime,
  personalDirectory: config.personalDirectory,
  routingDirectory: config.routingDirectory,
  allowLoopback: false,
}).then(application => { globalThis.__redMagicPersonalAcceptance.application = application; }).catch(async error => {
  fs.writeFileSync(config.startupError, String(error.stack || error), { mode: 0o600 });
  try { await runtime.close(); } catch {}
  electron.app.exit(1);
});
