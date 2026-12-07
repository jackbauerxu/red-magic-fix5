/* Explicit user-selected attachments only. No path-based file read or ambient filesystem access. */
export const MAX_ATTACHMENT_BYTES = 96 * 1024;
export const ATTACHMENT_MIMES = Object.freeze(['text/plain', 'text/markdown', 'application/json',
  'image/png', 'image/jpeg', 'image/gif', 'image/webp']);
const MIME = new Set(ATTACHMENT_MIMES);
const failure = () => new Error('附件需要 1 个不超过 96 KiB 的 UTF-8 文本、PNG、JPEG、GIF 或 WebP；内容与格式必须一致。草稿未发送。');
function validName(name) {
  return typeof name === 'string' && name.length >= 1 && name.length <= 255 && !/[\p{C}\u2028\u2029/\\]/u.test(name);
}
function validateBytes(bytes, mime) {
  if (!(bytes instanceof Uint8Array) || !bytes.length || bytes.length > MAX_ATTACHMENT_BYTES || !MIME.has(mime)) throw failure();
  const prefix = (hex) => hex.match(/../g).every((x, i) => bytes[i] === parseInt(x, 16));
  if (mime === 'image/png' && !prefix('89504e470d0a1a0a')) throw failure();
  if (mime === 'image/jpeg' && !prefix('ffd8ff')) throw failure();
  if (mime === 'image/gif' && !(prefix('474946383761') || prefix('474946383961'))) throw failure();
  if (mime === 'image/webp' && (bytes.length < 12 || !prefix('52494646') || String.fromCharCode(...bytes.subarray(8, 12)) !== 'WEBP')) throw failure();
  if (!mime.startsWith('image/')) new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(bytes);
  return bytes;
}
export function attachmentBytes(value) {
  if (!value || typeof value !== 'object' || Array.isArray(value)
      || Object.keys(value).sort().join() !== 'bytes,data_base64,mime,name,sha256' || !validName(value.name)
      || !MIME.has(value.mime) || !Number.isSafeInteger(value.bytes) || value.bytes < 1 || value.bytes > MAX_ATTACHMENT_BYTES
      || typeof value.sha256 !== 'string' || !/^[a-f0-9]{64}$/.test(value.sha256)
      || typeof value.data_base64 !== 'string' || value.data_base64.length > 131072) throw failure();
  let binary;
  try { binary = atob(value.data_base64); } catch { throw failure(); }
  if (btoa(binary) !== value.data_base64 || binary.length !== value.bytes) throw failure();
  return validateBytes(Uint8Array.from(binary, (char) => char.charCodeAt(0)), value.mime);
}
export async function readAttachment(file) {
  if (!(file instanceof File) || !validName(file.name) || file.size < 1 || file.size > MAX_ATTACHMENT_BYTES) throw failure();
  const extensions = { txt: 'text/plain', md: 'text/markdown', markdown: 'text/markdown', json: 'application/json',
    png: 'image/png', jpg: 'image/jpeg', jpeg: 'image/jpeg', gif: 'image/gif', webp: 'image/webp' };
  const mime = MIME.has(file.type) ? file.type : !file.type ? extensions[file.name.split('.').at(-1).toLowerCase()] : undefined;
  if (!MIME.has(mime)) throw failure();
  const bytes = validateBytes(new Uint8Array(await file.arrayBuffer()), mime);
  if (bytes.length !== file.size) throw failure();
  const digest = new Uint8Array(await crypto.subtle.digest('SHA-256', bytes));
  const sha256 = [...digest].map((value) => value.toString(16).padStart(2, '0')).join('');
  let binary = ''; for (const value of bytes) binary += String.fromCharCode(value);
  return { name: file.name, mime, bytes: bytes.length, sha256, data_base64: btoa(binary) };
}
