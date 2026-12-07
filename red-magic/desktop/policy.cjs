'use strict';

const LAUNCHER = 'redmagic://launcher/';

function workspaceOrigin(value, allowLoopback = false) {
  if (typeof value !== 'string' || value.length > 2048 || !value.length ||
      value !== value.trim() || /[\u0000-\u0020\u007f\\]/u.test(value)) {
    throw new Error('请输入完整的 HTTPS 工作区地址。');
  }
  let url;
  try { url = new URL(value); } catch { throw new Error('工作区地址格式不正确。'); }
  if (url.username || url.password || url.search || url.hash ||
      !url.hostname || !['', '/'].includes(url.pathname)) {
    throw new Error('只填写工作区域名，不要填写凭据、路径、查询参数或片段。');
  }
  if (url.protocol === 'https:') return url.origin;
  // URL() normalizes legacy integer/short IPv4 spellings. Do not authorize them.
  const literalLoopback = /^http:\/\/(127\.0\.0\.1|\[::1\])(?::([1-9][0-9]{0,4}))?\/?$/u.test(value);
  if (allowLoopback && url.protocol === 'http:' && literalLoopback &&
      ['127.0.0.1', '[::1]'].includes(url.hostname)) return url.origin;
  throw new Error('工作区必须使用 HTTPS；HTTP 只用于明确开启的数字回环开发测试。');
}

function sameOriginNavigation(value, origin) {
  try {
    const url = new URL(value);
    return !url.username && !url.password &&
      ['https:', 'http:'].includes(url.protocol) && url.origin === origin;
  } catch { return false; }
}

function allowedRequest(value, origin) {
  if (sameOriginNavigation(value, origin)) return true;
  try {
    const url = new URL(value);
    const base = new URL(origin);
    if (url.username || url.password) return false;
    if (url.protocol === 'wss:' && base.protocol === 'https:') {
      url.protocol = 'https:';
      return url.origin === origin;
    }
    if (url.protocol === 'ws:' && base.protocol === 'http:') {
      url.protocol = 'http:';
      return url.origin === origin;
    }
    return url.protocol === 'blob:' && url.origin === origin;
  } catch { return false; }
}

function isLauncherSender(event, launcher) {
  return Boolean(launcher && !launcher.isDestroyed() &&
    event.sender === launcher.webContents && event.senderFrame &&
    event.senderFrame === launcher.webContents.mainFrame &&
    event.senderFrame.url === LAUNCHER);
}

function securePreferences(session, preload) {
  const prefs = {
    session, sandbox: true, contextIsolation: true, nodeIntegration: false,
    nodeIntegrationInWorker: false, nodeIntegrationInSubFrames: false,
    webSecurity: true, allowRunningInsecureContent: false, webviewTag: false,
    experimentalFeatures: false, navigateOnDragDrop: false, devTools: false,
    safeDialogs: true, spellcheck: false,
  };
  if (preload) prefs.preload = preload;
  return prefs;
}

module.exports = { LAUNCHER, workspaceOrigin, sameOriginNavigation,
  allowedRequest, isLauncherSender, securePreferences };
