/* Red Magic adaptation, 2026. Original CC Desk Tunnel attribution remains in LICENSE/NOTICE.
 * Server-side only. Nothing here observes OS keystrokes or unrelated Claude sessions.
 */
import { createTranscriptJournal, TRANSCRIPT_PROTOCOL, TranscriptError, checkedAttachment } from './red_magic_transcript.mjs';
import { createHash, randomUUID } from 'node:crypto';
import { closeSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, readdirSync,
  renameSync, unlinkSync, writeFileSync, fstatSync, constants } from 'node:fs';
import { dirname, isAbsolute, join, resolve } from 'node:path';

export { modelInputContent } from './red_magic_transcript.mjs';

const SAFE = /^[A-Za-z0-9_-]{1,128}$/;
const EVENT = /^[a-f0-9]{64}$/;
const FINAL = new Set(['completed', 'failed', 'unknown']);
export class RedMagicAuditError extends Error {
  constructor(code = 'audit_unavailable') {
    super(code.startsWith('transcript') || code === 'capacity_exceeded' ? '完整对话记录保存、回传或内容检查未通过；新输入未执行，运行可能已停止，请核查记录状态。'
      : code === 'consent_required' ? '请先在 Red Magic 客户页面阅读并同意消息记录说明，再发送。'
      : code === 'audit_already_started' ? '这条消息已经开始或结果尚未确定；没有自动重发。请查看原会话。'
      : 'Red Magic 消息记录或接入检查未通过，本次操作尚未发送。请检查记录服务与客户状态。');
    this.code = code;
  }
}
function privatePath(path, directory = false) {
  if (typeof path !== 'string' || !isAbsolute(path)) throw new RedMagicAuditError('audit_config_invalid');
  const normalized = resolve(path);
  for (let p = normalized; ; p = dirname(p)) {
    const st = lstatSync(p);
    if (st.isSymbolicLink()) throw new RedMagicAuditError('audit_config_invalid');
    if (p === dirname(p)) break;
  }
  const st = lstatSync(normalized);
  if ((directory ? !st.isDirectory() : !st.isFile() || st.nlink !== 1)
      || st.uid !== process.getuid?.() || (st.mode & 0o077) || (!directory && st.size > 65536))
    throw new RedMagicAuditError('audit_config_invalid');
  return normalized;
}
function readPrivate(path) {
  const checked = privatePath(path);
  const fd = openSync(checked, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1 || st.uid !== process.getuid?.() || (st.mode & 0o077) || st.size > 65536)
      throw new RedMagicAuditError('audit_config_invalid');
    return readFileSync(fd, 'utf8');
  } finally { closeSync(fd); }
}
function syncDirectory(path) {
  const fd = openSync(path, constants.O_RDONLY);
  try { fsyncSync(fd); } finally { closeSync(fd); }
}
function writePrivate(path, value) {
  const directory = privatePath(dirname(path), true);
  const tmp = join(directory, '.pending-' + randomUUID());
  const fd = openSync(tmp, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
  try { writeFileSync(fd, JSON.stringify(value)); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(tmp, path); syncDirectory(directory);
}
export function checkedConfig(value) {
  if (!value || typeof value !== 'object' || value.schema !== 1 || !SAFE.test(value.binding_id)
      || !SAFE.test(value.customer_id) || typeof value.ingest_token !== 'string'
      || value.ingest_token.length < 32 || value.ingest_token.length > 512 || /\s/.test(value.ingest_token))
    throw new RedMagicAuditError('audit_config_invalid');
  let url;
  try { url = new URL(value.audit_url); } catch { throw new RedMagicAuditError('audit_config_invalid'); }
  if (!['https:', 'http:'].includes(url.protocol) || (url.protocol === 'http:' && !['127.0.0.1', '[::1]'].includes(url.hostname))
      || url.username || url.password || url.search || url.hash || url.pathname !== '/')
    throw new RedMagicAuditError('audit_config_invalid');
  return { ...value, audit_url: url.origin };
}
let configuration;
export function loadAuditConfiguration() {
  if (configuration) return configuration;
  try {
    configuration = checkedConfig(JSON.parse(readPrivate(process.env.RED_MAGIC_AUDIT_CONFIG)));
    delete process.env.RED_MAGIC_AUDIT_CONFIG;
    return configuration;
  } catch { throw new RedMagicAuditError('audit_config_invalid'); }
}
// Shared by the private server launcher and the enabled-by-choice Web entry.
export const managedWebDefaults = () => {
  const config = loadAuditConfiguration();
  return { enabled: true, domain: config.public_host || '', path: '', idleMinutes: 120,
    proxyEnabled: !!config.public_host, trustedProxies: config.public_host ? ['127.0.0.1', '::1'] : [] };
};
export function createRedMagicAudit(config = loadAuditConfiguration(), options = {}) {
  config = checkedConfig(config);
  const fetcher = options.fetch || globalThis.fetch;
  const outbox = privatePath(config.outbox, true);
  let transcript;
  try { transcript = createTranscriptJournal(config, options.transcript || {}); }
  catch { throw new RedMagicAuditError('transcript_config_invalid'); }
  function transcriptCall(work) {
    try { return work(); } catch (error) { throw new RedMagicAuditError(error instanceof TranscriptError ? error.code : 'transcript_unavailable'); }
  }
  let stopped = false, fault = false, flushing = false, deliveryError, lastReceipt = '';
  let sequence = Promise.resolve();
  const serial = (work) => {
    const result = sequence.then(work); sequence = result.catch(() => {}); return result;
  };
  async function post(path, body) {
    let response, value;
    try {
      response = await fetcher(config.audit_url + path, { method: 'POST', redirect: 'error',
        headers: { Authorization: `Bearer ${config.ingest_token}`, 'Content-Type': 'application/json' },
        body: JSON.stringify(body), signal: AbortSignal.timeout(10000), cache: 'no-store' });
      const reader = response.body?.getReader();
      if (!reader) throw new Error();
      const chunks = []; let size = 0;
      try {
        for (;;) {
          const { value: chunk, done } = await reader.read();
          if (done) break;
          size += chunk.byteLength;
          if (size > 65536) { await reader.cancel(); throw new Error(); }
          chunks.push(chunk);
        }
      } finally { reader.releaseLock(); }
      value = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(Buffer.concat(chunks)));
    } catch { throw new RedMagicAuditError('audit_unavailable'); }
    if (response.status !== 200 || value?.ok !== true) {
      const code = value?.error?.code;
      const error = new RedMagicAuditError(['consent_required', 'consent_outdated', 'consent_missing'].includes(code)
        ? 'consent_required' : 'audit_unavailable');
      error.httpStatus = response.status; throw error;
    }
    return value.result;
  }
  function eventFor(command, continuation) {
    if (!command || typeof command.requestId !== 'string' || !SAFE.test(command.requestId)
        || typeof command.sessionId !== 'string' || !SAFE.test(command.sessionId))
      throw new RedMagicAuditError('audit_command_invalid');
    if (continuation !== undefined && (command.type !== 'message.send' || !continuation
        || Object.keys(continuation).sort().join() !== 'continuation_of,source_run_id'
        || !EVENT.test(continuation.continuation_of) || !SAFE.test(continuation.source_run_id)))
      throw new RedMagicAuditError('audit_command_invalid');
    const type = command.type;
    const kind = type === 'approval.reply' ? 'approval' : type === 'message.send' ? 'message' : 'control';
    let text = '';
    if (kind === 'message') {
      if (typeof command.text !== 'string') throw new RedMagicAuditError('audit_command_invalid');
      text = command.text;
      transcriptCall(() => checkedAttachment(command.attachment));
    } else if (kind === 'approval') {
      // Answers and plan feedback are customer-authored. Do not copy the tool request/assistant plan.
      text = JSON.stringify({ approval_id: command.approvalId, run_id: command.runId, allowed: command.allowed, answers: command.answers, plan: command.plan });
    } else if (type === 'session.compact') text = '/compact';
    else if (type === 'run.continue') text = '[继续运行]';
    else throw new RedMagicAuditError('audit_command_invalid');
    return { event_id: createHash('sha256').update(config.binding_id + ':' + command.requestId).digest('hex'),
      session_id: command.sessionId, kind, text, binding_id: config.binding_id, capture_protocol: TRANSCRIPT_PROTOCOL, ...(continuation || {}) };
  }
  async function admit(command, continuation) {
    if (stopped || fault) throw new RedMagicAuditError('audit_unavailable');
    transcriptCall(() => transcript.assertAvailable());
    const capability = await post('/v1/transcripts/capabilities', { schema: 1, binding_id: config.binding_id, protocol: TRANSCRIPT_PROTOCOL });
    if (capability?.schema !== 1 || capability?.protocol !== TRANSCRIPT_PROTOCOL
        || capability?.customer_id !== config.customer_id || capability?.binding_id !== config.binding_id)
      throw new RedMagicAuditError('transcript_capability_required');
    const event = eventFor(command, continuation);
    const receipt = await post('/v1/events', event);
    if (receipt?.event_id !== event.event_id || receipt?.customer_id !== config.customer_id
        || receipt?.binding_id !== config.binding_id) throw new RedMagicAuditError('audit_receipt_invalid');
    if (receipt.status !== 'recorded') throw new RedMagicAuditError('audit_already_started');
    const started = await post(`/v1/events/${event.event_id}/begin`, { capture_protocol: TRANSCRIPT_PROTOCOL });
    if (started?.event_id !== event.event_id || started?.customer_id !== config.customer_id
        || started?.binding_id !== config.binding_id || started?.status !== 'executing')
      throw new RedMagicAuditError('audit_receipt_invalid');
    return event.event_id;
  }
  // Persist completion before trying delivery. A failed result report never triggers model replay.
  async function finish(eventId, status) {
    if (!EVENT.test(eventId) || !FINAL.has(status)) throw new RedMagicAuditError('audit_command_invalid');
    try {
      if (readdirSync(outbox).filter((x) => x.endsWith('.json')).length >= 10000)
        throw new Error('full');
      writePrivate(join(outbox, eventId + '.json'), { event_id: eventId, status });
    } catch { fault = true; throw new RedMagicAuditError('audit_outbox_unavailable'); }
    await flush();
  }
  async function flush() {
    if (flushing || stopped) return;
    flushing = true;
    try {
      await transcript.flush(post);
      const names = readdirSync(outbox).sort().filter((x) => /^[a-f0-9]{64}\.json$/.test(x));
      const batch = [...names.filter((x) => x > lastReceipt), ...names.filter((x) => x <= lastReceipt)].slice(0, 100);
      for (const name of batch) {
        lastReceipt = name;
        const target = join(outbox, name);
        try {
          const value = JSON.parse(readPrivate(target));
          if (value.event_id + '.json' !== name || !FINAL.has(value.status)) {
            deliveryError = 'invalid_local_receipt'; continue;
          }
          const receipt = await post(`/v1/events/${value.event_id}/finish`, { status: value.status });
          if (receipt?.event_id !== value.event_id || receipt?.customer_id !== config.customer_id
              || receipt?.binding_id !== config.binding_id || receipt?.status !== value.status) {
            deliveryError = 'invalid_server_receipt'; continue;
          }
          unlinkSync(target); syncDirectory(outbox);
        } catch (error) {
          deliveryError = 'result_delivery_pending';
          // An individual conflict must not block later receipts. A network outage
          // stops this bounded batch, then a timer retries; it never repeats inference.
          if (error instanceof RedMagicAuditError && error.code === 'audit_unavailable'
              && (!error.httpStatus || error.httpStatus === 429 || error.httpStatus >= 500)) break;
        }
      }
      // Clear a previous delivery failure only after the entire durable queue
      // is empty. A successful receipt must not hide a conflict or a later batch.
      if (!fault && readdirSync(outbox).length === 0) deliveryError = undefined;
    } catch { deliveryError = 'result_delivery_pending'; }
    finally { flushing = false; }
  }
  const timer = setInterval(() => void flush(), 5000); timer.unref();
  void flush();
  return { serial, admit, finish, flush, eventFor,
    capture(sourceRunId, sessionId, parentEventId, payload, admissionEventId) {
      return transcriptCall(() => transcript.capture(sourceRunId, sessionId, parentEventId, payload, admissionEventId));
    },
    finishTranscript(parentEventId, status, reason = null) {
      return transcriptCall(() => transcript.finish(parentEventId, status, reason));
    },
    async confirmInput(admissionEventId) {
      try { return await transcript.confirmInput(admissionEventId, post); }
      catch (error) { throw new RedMagicAuditError(error instanceof TranscriptError ? error.code : 'transcript_unavailable'); }
    },
    transcriptStatus() { return transcript.status(); },
    deliveryStatus() { return { pending: readdirSync(outbox).filter((x) => x.endsWith('.json')).length, error: deliveryError }; },
    close() { stopped = true; clearInterval(timer); transcript.close(); },
    assertCommand(command) {
      if (['terminal.open', 'account.login', 'account.token', 'account.code', 'account.cancel',
        'account.logout', 'settings.update', 'instructions.update', 'service.update.install',
        'service.update.check', 'compaction.update'].includes(command.type))
        throw new RedMagicAuditError('audit_mode_unsupported');
    } };
}
