// Red Magic: local-only import of the customer workspace connection file.
// This module never sends a request, stores a credential, or changes a location.
export const MAX_CONNECTION_BYTES = 16 * 1024;

const fields = new Set(['schema', 'kind', 'customer_id', 'binding_id', 'workspace_url',
  'workspace_token', 'audit_portal_url', 'note']);
const required = ['schema', 'kind', 'customer_id', 'binding_id', 'workspace_url',
  'workspace_token', 'audit_portal_url'];
const identifier = /^[A-Za-z0-9_-]{1,128}$/;
const tokenPattern = /^[A-Za-z0-9_-]{32,256}$/;
const messages = {
  invalid: '连接文件无效。请选择管理员发给本人的 Red-Magic.desk.json，不要选择采集文件或 API Key。',
  origin: '此文件属于另一个工作区地址。请自行核对并打开管理员给你的正确地址，再选择文件；本页不会跳转或发送凭据。',
};
class ConnectionImportError extends Error {
  constructor(code) { super(messages[code]); this.code = code; }
}
const invalid = () => new ConnectionImportError('invalid');

// The supported format is one flat object. Parse its keys before JSON.parse
// can discard duplicates, and accept only scalar JSON values.
function flatObject(text) {
  let cursor = 0;
  const whitespace = () => { while (/^[\t\n\r ]$/.test(text[cursor] ?? '')) cursor++; };
  const string = () => {
    const start = cursor;
    if (text[cursor++] !== '"') throw invalid();
    let escaped = false;
    while (cursor < text.length) {
      const character = text[cursor++];
      if (!escaped && character === '"') {
        try { return JSON.parse(text.slice(start, cursor)); } catch { throw invalid(); }
      }
      if (!escaped && character === '\\') escaped = true;
      else escaped = false;
    }
    throw invalid();
  };
  whitespace();
  if (text[cursor++] !== '{') throw invalid();
  const result = Object.create(null);
  const seen = new Set();
  whitespace();
  if (text[cursor] !== '}') {
    while (true) {
      whitespace();
      const key = string();
      if (!fields.has(key) || seen.has(key)) throw invalid();
      seen.add(key);
      whitespace();
      if (text[cursor++] !== ':') throw invalid();
      whitespace();
      let value;
      if (text[cursor] === '"') value = string();
      else {
        const start = cursor;
        while (cursor < text.length && !/[\s,}]/.test(text[cursor])) cursor++;
        const primitive = text.slice(start, cursor);
        if (!/^(?:-?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?|true|false|null)$/.test(primitive)) throw invalid();
        try { value = JSON.parse(primitive); } catch { throw invalid(); }
      }
      result[key] = value;
      whitespace();
      if (text[cursor] === '}') break;
      if (text[cursor++] !== ',') throw invalid();
    }
  }
  cursor++;
  whitespace();
  if (cursor !== text.length || required.some((key) => !seen.has(key))) throw invalid();
  return result;
}

function origin(value, workspace = true) {
  if (typeof value !== 'string' || !value || value.length > 2048 || /[\s\\\x00-\x1f\x7f]/.test(value)) throw invalid();
  let url;
  try { url = new URL(value); } catch { throw invalid(); }
  if (url.username || url.password || url.search || url.hash || url.pathname !== '/') throw invalid();
  if (url.protocol === 'https:') {
    if (workspace && url.port) throw invalid();
  } else if (url.protocol === 'http:') {
    if (workspace ? (url.hostname !== '127.0.0.1' || !url.port || Number(url.port) < 1024)
      : !['127.0.0.1', '[::1]'].includes(url.hostname)) throw invalid();
  } else throw invalid();
  // URL can normalize unusual IPv4 forms or escaped host names. The exported
  // file uses a canonical origin; do not quietly reinterpret another spelling.
  if (value !== url.origin && value !== url.origin + '/') throw invalid();
  return url.origin;
}

export function parseConnection(text, currentLocation) {
  if (typeof text !== 'string' || !text || new TextEncoder().encode(text).byteLength > MAX_CONNECTION_BYTES) throw invalid();
  const value = flatObject(text);
  if (value.schema !== 1 || value.kind !== 'red-magic-desk'
      || typeof value.customer_id !== 'string' || !identifier.test(value.customer_id)
      || typeof value.binding_id !== 'string' || !identifier.test(value.binding_id)
      || typeof value.workspace_token !== 'string' || !tokenPattern.test(value.workspace_token)
      || ('note' in value && (typeof value.note !== 'string' || value.note.length > 4096))) throw invalid();
  const workspaceOrigin = origin(value.workspace_url);
  origin(value.audit_portal_url, false);
  let current;
  try { current = new URL(currentLocation); } catch { throw invalid(); }
  if (current.username || current.password || workspaceOrigin !== current.origin) {
    throw new ConnectionImportError('origin');
  }
  return {token: value.workspace_token, customerId: value.customer_id, bindingId: value.binding_id,
    workspaceOrigin};
}

export function createConnectionImporter({currentLocation, onStart, onComplete, onError, onFinish}) {
  let generation = 0;
  let pending = false;
  return {
    get pending() { return pending; },
    cancel(notify = true) { generation++; pending = false; if (notify) onFinish(); },
    async read(file) {
      const current = ++generation;
      pending = true;
      onStart();
      try {
        if (!file || !Number.isSafeInteger(file.size) || file.size < 1 || file.size > MAX_CONNECTION_BYTES
            || typeof file.arrayBuffer !== 'function') throw invalid();
        const location = currentLocation();
        const bytes = await file.arrayBuffer();
        if (current !== generation) return;
        if (!(bytes instanceof ArrayBuffer) || bytes.byteLength !== file.size) throw invalid();
        let text;
        try { text = new TextDecoder('utf-8', {fatal: true, ignoreBOM: true}).decode(bytes); }
        catch { throw invalid(); }
        const result = parseConnection(text, location);
        if (current !== generation) return;
        if (new URL(currentLocation()).origin !== result.workspaceOrigin) throw invalid();
        onComplete(result);
      } catch (error) {
        if (current !== generation) return;
        // Only our fixed validation messages may reach the page. File or decoder
        // exceptions can contain arbitrary paths or bytes from the private file.
        const message = error instanceof ConnectionImportError ? messages[error.code] : messages.invalid;
        onError(message);
      } finally {
        if (current === generation) { pending = false; onFinish(); }
      }
    },
  };
}
