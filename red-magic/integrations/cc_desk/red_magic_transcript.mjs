/* Red Magic visible-conversation journal. Server-only; no model or filesystem discovery.
 * Every accepted visible event is encrypted and fsynced before its caller may publish it.
 * Delivery is at least once; only an identity/hash-exact central ACK retires ciphertext.
 */
import { attachmentBytes } from './red_magic_attachment.mjs';
import { createCipheriv, createDecipheriv, createHash, randomBytes, randomUUID } from 'node:crypto';
import { constants, closeSync, fstatSync, fsyncSync, lstatSync, mkdirSync, openSync,
  readFileSync, readdirSync, renameSync, rmdirSync, unlinkSync, writeFileSync } from 'node:fs';
import { basename, dirname, isAbsolute, join, resolve } from 'node:path';

export const TRANSCRIPT_PROTOCOL = 'red-magic-visible-transcript-v1';
const HEX = /^[a-f0-9]{64}$/;
const ID = /^[A-Za-z0-9_-]{1,128}$/;
const RECORD_FILE = /^(\d{12})-([a-f0-9]{64})\.enc$/;
const ZERO = '0'.repeat(64);
const IGNORED = new Set(['thinking.delta', 'native.capabilities', 'native.session', 'native.context',
  'native.mode', 'native.metrics', 'native.title', 'turn.stats']);
const LIMIT = 65536, MAX_EVENT = 8 * 1024 * 1024, MAX_BATCH = 256 * 1024;
const RESERVED_BYTES = 512 * 1024, RESERVED_RECORDS = 8, MAX_RUN_RECORDS = 100000;
const sha = (value) => createHash('sha256').update(value).digest('hex');
const fields = Object.freeze({
  'message.user': ['messageId', 'text', 'scenario', 'continued', 'attachment'],
  'message.delivery': ['messageId', 'status'],
  'text.delta': ['messageId', 'text'],
  'tool.requested': ['toolId', 'name', 'input', 'target'],
  'tool.input': ['toolId', 'input'],
  'tool.input.delta': ['toolId', 'text'],
  'tool.output': ['toolId', 'stream', 'text'],
  'tool.result': ['toolId', 'status', 'output', 'exitCode'],
  'tool.progress': ['toolId', 'elapsedSeconds'],
  'tool.task': ['toolId', 'taskId'],
  'approval.requested': ['approvalId', 'toolId', 'reason', 'safetyCheck'],
  'approval.resolved': ['approvalId', 'allowed', 'mode', 'edited'],
  'approval.reply': ['approvalId', 'allowed', 'answers', 'plan'],
  'run.status': ['status', 'connectionId', 'surface', 'waiting', 'activity', 'reason'],
  'run.error': ['code', 'message'],
  'native.notice': ['text'],
  'native.compact': ['trigger', 'previousTokens'],
  'native.progress': ['taskId', 'tool', 'toolUses', 'summary'],
  'native.tasks': ['tasks'],
});
export class TranscriptError extends Error {
  constructor(code = 'transcript_unavailable') {
    super('完整对话记录未能安全保存或确认；本次运行已停止，记录状态仍需核查。');
    this.code = code;
  }
}
function fail(code = 'transcript_invalid') { throw new TranscriptError(code); }
function directory(path) {
  if (typeof path !== 'string' || !isAbsolute(path)) fail('transcript_config_invalid');
  const target = resolve(path);
  for (let item = target; ; item = dirname(item)) {
    if (lstatSync(item).isSymbolicLink()) fail('transcript_config_invalid');
    if (item === dirname(item)) break;
  }
  const st = lstatSync(target);
  if (!st.isDirectory() || st.uid !== process.getuid?.() || (st.mode & 0o077)) fail('transcript_config_invalid');
  return target;
}
function readPrivate(path, maximum = 200000) {
  directory(dirname(path));
  const fd = openSync(path, constants.O_RDONLY | constants.O_NOFOLLOW);
  try {
    const st = fstatSync(fd);
    if (!st.isFile() || st.nlink !== 1 || st.uid !== process.getuid?.() || (st.mode & 0o077) || st.size > maximum)
      fail('transcript_config_invalid');
    return readFileSync(fd);
  } finally { closeSync(fd); }
}
function syncDir(path) {
  const fd = openSync(directory(path), constants.O_RDONLY | constants.O_DIRECTORY);
  try { fsyncSync(fd); } finally { closeSync(fd); }
}
function atomic(path, raw) {
  const parent = directory(dirname(path));
  const temporary = join(parent, '.pending-' + basename(path) + '-' + randomUUID());
  const fd = openSync(temporary, constants.O_CREAT | constants.O_EXCL | constants.O_WRONLY | constants.O_NOFOLLOW, 0o600);
  try { writeFileSync(fd, raw); fsyncSync(fd); } finally { closeSync(fd); }
  renameSync(temporary, path); syncDir(parent);
}

export function checkedAttachment(value) {
  if (value === undefined) return undefined;
  try {
    const bytes = attachmentBytes(value);
    if (sha(bytes) !== value.sha256) fail('transcript_attachment_invalid');
    return { name: value.name, mime: value.mime, bytes: value.bytes, sha256: value.sha256, data_base64: value.data_base64 };
  } catch { fail('transcript_attachment_invalid'); }
}
export function modelInputContent(text, attachment) {
  if (!attachment) return text;
  const value = checkedAttachment(attachment);
  const content = [{ type: 'text', text }];
  if (value.mime.startsWith('image/')) content.push({ type: 'image', source: { type: 'base64', media_type: value.mime, data: value.data_base64 } });
  else content.push({ type: 'text', text: `附件 ${value.name} (${value.mime})\n` + new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }).decode(attachmentBytes(value)) });
  return content;
}

function pick(value, names) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) fail();
  const result = {};
  for (const key of names) if (value[key] !== undefined) result[key] = value[key];
  return result;
}
// Account/model/configuration objects and hidden reasoning never pass this allowlist.
export function visiblePayload(sourceRunId, payload, admissionEventId) {
  if (!payload || typeof payload.type !== 'string') fail();
  if (IGNORED.has(payload.type)) return null;
  if (!Object.hasOwn(fields, payload.type)) fail('transcript_event_unsupported');
  if (!ID.test(sourceRunId)) fail();
  const result = { type: payload.type, source_run_id: sourceRunId, ...pick(payload, fields[payload.type]) };
  if (result.type === 'message.user' || result.type === 'approval.reply') {
    if (!HEX.test(admissionEventId)) fail('transcript_admission_missing');
    result.admission_event_id = admissionEventId;
  }
  if (result.attachment !== undefined) result.attachment = checkedAttachment(result.attachment);
  if (result.type === 'approval.reply') {
    if (result.answers !== undefined) {
      if (!result.answers || typeof result.answers !== 'object' || Array.isArray(result.answers)
          || Object.values(result.answers).some((value) => typeof value !== 'string')) fail();
      result.answers = Object.fromEntries(Object.entries(result.answers));
    }
    if (result.plan !== undefined) {
      result.plan = pick(result.plan, ['mode', 'edited', 'feedback']);
      if (Object.values(result.plan).some((value) => typeof value !== 'string')) fail();
    }
  }
  if (result.type === 'native.tasks') {
    if (!Array.isArray(result.tasks)) fail();
    result.tasks = result.tasks.map((task) => {
      const value = pick(task, ['id', 'kind', 'description']);
      if (Object.values(value).some((item) => typeof item !== 'string')) fail();
      return value;
    });
  }
  for (const [key, value] of Object.entries(result))
    if (value !== null && typeof value === 'object' && !['answers', 'plan', 'tasks', 'attachment'].includes(key)) fail();
  // Reject non-JSON primitives rather than allowing JSON.stringify to silently drop them.
  const stack = [result];
  while (stack.length) {
    const value = stack.pop();
    if (value && typeof value === 'object') stack.push(...Object.values(value));
    else if (!(value === null || typeof value === 'string' || typeof value === 'boolean'
        || typeof value === 'number' && Number.isFinite(value))) fail();
  }
  return result;
}
export function entryFor(bindingId, state, kind, payloadJson) {
  const payload_sha256 = sha(payloadJson), sequence = state.sequence + 1;
  const previous_id = state.last_entry_id;
  const entry_id = sha([bindingId, state.run_id, String(sequence), previous_id ?? '', kind, payload_sha256].join('\n'));
  return { entry_id, parent_event_id: state.parent_event_id, session_id: state.session_id,
    run_id: state.run_id, sequence, previous_id, kind, payload_json: payloadJson, payload_sha256 };
}
function splitUtf8(text, maximum = 8192) {
  const pieces = []; let part = '', bytes = 0;
  for (const char of text) {
    const size = Buffer.byteLength(char);
    if (bytes + size > maximum) { pieces.push(part); part = ''; bytes = 0; }
    part += char; bytes += size;
  }
  if (part) pieces.push(part);
  return pieces;
}

export function createTranscriptJournal(config, options = {}) {
  const readOnly = options.readOnly === true;
  const root = directory(config.transcript_outbox);
  const key = readPrivate(config.transcript_key_file, 32);
  if (key.length !== 32 || !ID.test(config.customer_id) || !ID.test(config.binding_id)) fail('transcript_config_invalid');
  const origin = sha(new URL(config.audit_url).origin);
  const identity = { customer_id: config.customer_id, binding_id: config.binding_id, audit_origin_sha256: origin };
  const maxBytes = options.maxBytes ?? 64 * 1024 * 1024;
  const maxRecords = options.maxRecords ?? 20000;
  const runs = new Map(), admissions = new Map();
  let confirmedInProcess = false;
  let pending = 0, bytes = 0, fault, deliveryError, flushing = false, stopped = false;
  const aad = (runId, name) => Buffer.from(JSON.stringify({ schema: 1, kind: 'red-magic-transcript-outbox', ...identity, run_id: runId, object: name }));
  function encrypt(runId, name, value) {
    const iv = randomBytes(12), cipher = createCipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(aad(runId, name));
    const ciphertext = Buffer.concat([cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]);
    return Buffer.from(JSON.stringify({ schema: 1, algorithm: 'AES-256-GCM', iv: iv.toString('base64'),
      tag: cipher.getAuthTag().toString('base64'), ciphertext: ciphertext.toString('base64') }));
  }
  function decrypt(runId, name, raw) {
    const value = JSON.parse(raw.toString('utf8'));
    if (!value || value.schema !== 1 || value.algorithm !== 'AES-256-GCM'
        || Object.keys(value).sort().join() !== 'algorithm,ciphertext,iv,schema,tag') fail();
    for (const field of ['iv', 'tag', 'ciphertext'])
      if (typeof value[field] !== 'string' || Buffer.from(value[field], 'base64').toString('base64') !== value[field]) fail();
    const iv = Buffer.from(value.iv, 'base64'), tag = Buffer.from(value.tag, 'base64');
    if (iv.length !== 12 || tag.length !== 16) fail();
    const cipher = createDecipheriv('aes-256-gcm', key, iv);
    cipher.setAAD(aad(runId, name)); cipher.setAuthTag(tag);
    return JSON.parse(Buffer.concat([cipher.update(Buffer.from(value.ciphertext, 'base64')), cipher.final()]).toString('utf8'));
  }
  function save(run) { atomic(join(run.path, 'state.enc'), encrypt(run.state.run_id, 'state', run.state)); }
  function checkRecord(record, state) {
    if (!record || Object.keys(record).sort().join() !== 'entry_id,kind,parent_event_id,payload_json,payload_sha256,previous_id,run_id,sequence,session_id'
        || !Number.isSafeInteger(record.sequence) || record.sequence < 1 || !HEX.test(record.entry_id)
        || typeof record.payload_json !== 'string' || Buffer.byteLength(record.payload_json) > LIMIT
        || record.parent_event_id !== state.parent_event_id || record.run_id !== state.run_id || record.session_id !== state.session_id
        || sha(record.payload_json) !== record.payload_sha256) fail();
    const expected = entryFor(config.binding_id, { ...state, sequence: record.sequence - 1, last_entry_id: record.previous_id }, record.kind, record.payload_json);
    if (record.entry_id !== expected.entry_id) fail();
    const payload = JSON.parse(record.payload_json);
    if (payload.type !== record.kind || payload.source_run_id !== state.source_run_id) fail();
  }
  function append(run, payload, reserve = false) {
    if (readOnly || stopped || fault) fail(fault || 'transcript_unavailable');
    const raw = JSON.stringify(payload);
    if (Buffer.byteLength(raw) > LIMIT) fail('transcript_payload_too_large');
    if (run.state.sequence + 1 > MAX_RUN_RECORDS - (reserve ? 0 : 2)) fail('capacity_exceeded');
    const record = entryFor(config.binding_id, run.state, payload.type, raw);
    const encrypted = encrypt(run.state.run_id, record.entry_id, record);
    if (pending + 1 > maxRecords - (reserve ? 0 : RESERVED_RECORDS)
        || bytes + encrypted.length > maxBytes - (reserve ? 0 : RESERVED_BYTES)) fail('capacity_exceeded');
    const name = String(record.sequence).padStart(12, '0') + '-' + record.entry_id + '.enc';
    try {
      atomic(join(run.path, name), encrypted);
      const next = { ...run.state, sequence: record.sequence, last_entry_id: record.entry_id,
        chain_sha256: sha(run.state.chain_sha256 + '\n' + record.entry_id) };
      if (payload.type === 'transcript.gap') next.incomplete_reason = payload.reason;
      if (payload.type === 'transcript.end') { next.ended = true; if (!payload.complete) next.incomplete_reason = payload.reason || 'capture_failed'; }
      run.state = next;
      run.records.push({ record, name, bytes: encrypted.length }); pending++; bytes += encrypted.length;
      save(run);
    } catch { fault = 'transcript_persistence_failed'; fail(fault); }
    return record;
  }
  function endRun(run, status, reason = null) {
    if (run.state.ended) return;
    if (!['completed', 'failed', 'cancelled', 'interrupted'].includes(status)) fail();
    if (status === 'interrupted') reason ||= 'capture_interrupted';
    append(run, { type: 'transcript.end', source_run_id: run.state.source_run_id, status,
      complete: !reason && !run.state.incomplete_reason, reason: reason || run.state.incomplete_reason,
      previous_sequence: run.state.sequence, previous_entry_id: run.state.last_entry_id,
      chain_sha256: run.state.chain_sha256 }, true);
  }
  function gap(run, reason) {
    if (run.state.ended) return;
    append(run, { type: 'transcript.gap', source_run_id: run.state.source_run_id, reason }, true);
    endRun(run, 'interrupted', reason);
  }
  function load() {
    for (const runId of readdirSync(root).sort()) {
      if (!HEX.test(runId)) fail('transcript_outbox_invalid');
      const path = directory(join(root, runId));
      const names = readdirSync(path).sort();
      if (!names.length) { if (!readOnly) { rmdirSync(path); syncDir(root); } continue; }
      const state = decrypt(runId, 'state', readPrivate(join(path, 'state.enc')));
      if (state.schema !== 1 || state.run_id !== runId || state.parent_event_id !== runId
          || !ID.test(state.session_id) || !ID.test(state.source_run_id)
          || !Number.isSafeInteger(state.sequence) || !Number.isSafeInteger(state.acknowledged_sequence)
          || state.sequence < state.acknowledged_sequence || state.acknowledged_sequence < 0
          || typeof state.ended !== 'boolean' || !HEX.test(state.chain_sha256)
          || !HEX.test(state.acknowledged_chain_sha256)
          || (state.sequence ? !HEX.test(state.last_entry_id) : state.last_entry_id !== null)
          || (state.acknowledged_sequence ? !HEX.test(state.acknowledged_entry_id) : state.acknowledged_entry_id !== null)) fail();
      if (state.sequence === state.acknowledged_sequence && (state.last_entry_id !== state.acknowledged_entry_id
          || state.chain_sha256 !== state.acknowledged_chain_sha256)) fail();
      const run = { state, path, records: [] };
      let sequence = state.acknowledged_sequence, previous = state.acknowledged_entry_id;
      let chain = state.acknowledged_chain_sha256;
      for (const name of names) {
        if (name === 'state.enc') continue;
        // Only an authenticated, recognizable uncommitted temporary file may be discarded.
        // Partial/corrupt/unknown bytes stop recovery for diagnosis; they are never called delivered.
        if (name.startsWith('.pending-')) {
          const temporary = /^\.pending-(state\.enc|\d{12}-([a-f0-9]{64})\.enc)-[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.exec(name);
          if (!temporary) fail('transcript_outbox_invalid');
          const content = decrypt(runId, temporary[2] || 'state', readPrivate(join(path, name)));
          if (temporary[2]) checkRecord(content, state);
          else if (content.run_id !== runId || content.session_id !== state.session_id || content.source_run_id !== state.source_run_id) fail();
          if (!readOnly) { unlinkSync(join(path, name)); syncDir(path); } continue;
        }
        const match = RECORD_FILE.exec(name); if (!match) fail();
        const raw = readPrivate(join(path, name));
        const record = decrypt(runId, match[2], raw); checkRecord(record, state);
        if (record.sequence !== Number(match[1]) || record.entry_id !== match[2]) fail();
        if (record.sequence <= state.acknowledged_sequence) { if (!readOnly) { unlinkSync(join(path, name)); syncDir(path); } continue; }
        if (record.sequence !== sequence + 1 || record.previous_id !== previous) fail('transcript_chain_invalid');
        sequence = record.sequence; previous = record.entry_id; chain = sha(chain + '\n' + record.entry_id);
        if (record.kind === 'transcript.end') {
          run.state.ended = true; const end = JSON.parse(record.payload_json);
          if (!end.complete) run.state.incomplete_reason = end.reason || 'capture_failed';
        }
        if (record.kind === 'transcript.gap') run.state.incomplete_reason = JSON.parse(record.payload_json).reason;
        run.records.push({ record, name, bytes: raw.length }); pending++; bytes += raw.length;
        if (pending > maxRecords || bytes > maxBytes) fail('capacity_exceeded');
        if (sequence === state.sequence && (previous !== state.last_entry_id || chain !== state.chain_sha256)) fail();
      }
      if (sequence < state.sequence) fail('transcript_chain_invalid');
      run.state = { ...run.state, sequence, last_entry_id: previous, chain_sha256: chain };
      runs.set(runId, run); if (!readOnly) save(run);
    }
    if (pending > maxRecords || bytes > maxBytes) fail('capacity_exceeded');
    // Restoring delivery never resumes inference. An unsealed native process ended at restart.
    if (!readOnly) for (const run of runs.values()) if (!run.state.ended) {
      if (run.state.incomplete_reason) endRun(run, 'interrupted', run.state.incomplete_reason);
      else gap(run, 'process_restarted');
    }
  }
  try { load(); } catch { fault = 'transcript_outbox_invalid'; }
  function ensureRun(sourceRunId, sessionId, parentEventId) {
    if (!ID.test(sourceRunId) || !ID.test(sessionId) || !HEX.test(parentEventId)) fail('transcript_admission_missing');
    let run = runs.get(parentEventId);
    if (run) {
      if (run.state.source_run_id !== sourceRunId || run.state.session_id !== sessionId) fail('transcript_binding_mismatch');
      return run;
    }
    assertAvailable();
    const path = join(root, parentEventId);
    mkdirSync(path, { mode: 0o700 }); syncDir(root);
    run = { path, records: [], state: { schema: 1, run_id: parentEventId, parent_event_id: parentEventId,
      source_run_id: sourceRunId, session_id: sessionId, sequence: 0, last_entry_id: null, chain_sha256: ZERO,
      acknowledged_sequence: 0, acknowledged_entry_id: null, acknowledged_chain_sha256: ZERO,
      ended: false, incomplete_reason: null } };
    save(run); runs.set(parentEventId, run); return run;
  }
  function assertAvailable() {
    if (readOnly || stopped || fault) fail(fault || 'transcript_unavailable');
    if (pending >= maxRecords - RESERVED_RECORDS || bytes >= maxBytes - RESERVED_BYTES) fail('capacity_exceeded');
  }
  function capture(sourceRunId, sessionId, parentEventId, payload, admissionEventId) {
    const value = visiblePayload(sourceRunId, payload, admissionEventId);
    if (!value) return false;
    const run = ensureRun(sourceRunId, sessionId, parentEventId);
    if (run.state.ended) return false;
    try {
      const raw = JSON.stringify(value), length = Buffer.byteLength(raw);
      if (length <= LIMIT) append(run, value);
      else {
        if (length > MAX_EVENT)
          fail('transcript_payload_too_large');
        const parts = splitUtf8(raw), digest = sha(raw);
        const groupId = sha([run.state.run_id, String(run.state.sequence + 1), digest].join('\n'));
        for (let index = 0; index < parts.length; index++) append(run, { type: 'transcript.part', source_run_id: sourceRunId,
          source_kind: value.type, group_id: groupId, part: index + 1, parts: parts.length,
          payload_sha256: digest, payload_bytes: length, text: parts[index] });
      }
      if (admissionEventId && ['message.user', 'approval.reply'].includes(value.type))
        admissions.set(admissionEventId, { run_id: parentEventId, sequence: run.state.sequence, review: null });
      return true;
    } catch (error) {
      if (!fault) { try { gap(run, error.code === 'capacity_exceeded' ? 'capacity_exceeded' : 'capture_failed'); } catch {} }
      throw error instanceof TranscriptError ? error : new TranscriptError('transcript_capture_failed');
    }
  }
  function finish(parentEventId, status = 'interrupted', reason = null) {
    const run = runs.get(parentEventId); if (!run) return;
    try { endRun(run, status, reason); }
    catch (error) { fault ||= 'transcript_persistence_failed'; throw error; }
  }
  async function flushBatch(post) {
    if (flushing || readOnly || stopped || fault) return;
    flushing = true;
    try {
      for (const run of [...runs.values()]) {
        const selected = []; let size = Buffer.byteLength(JSON.stringify({ schema: 1, binding_id: config.binding_id, records: [] }));
        for (const item of run.records) {
          const next = Buffer.byteLength(JSON.stringify(item.record)) + 1;
          if (selected.length >= 32 || size + next > MAX_BATCH) break;
          selected.push(item); size += next;
        }
        if (selected.length) {
          let receipt;
          try { receipt = await post('/v1/transcripts', { schema: 1, binding_id: config.binding_id, records: selected.map((item) => item.record) }); }
          catch { deliveryError = 'transcript_delivery_pending'; break; }
          const accepted = receipt?.accepted;
          if (receipt?.schema !== 1 || receipt?.customer_id !== config.customer_id || receipt?.binding_id !== config.binding_id
              || !Array.isArray(accepted) || accepted.length !== selected.length
              || accepted.some((item, index) => !item || Object.keys(item).sort().join() !== 'duplicate,entry_id,payload_sha256,review,run_id,sequence'
                || typeof item.duplicate !== 'boolean'
                || ['entry_id', 'payload_sha256', 'run_id', 'sequence'].some((key) => item[key] !== selected[index].record[key])
                || !['allowed', 'blocked', 'pending'].includes(item.review?.status)
                || !['clear', 'alert', 'block'].includes(item.review?.outcome)
                || !Number.isSafeInteger(item.review?.policy_revision) || item.review.policy_revision < 0
                || !HEX.test(item.review?.policy_sha256))) {
            deliveryError = 'transcript_receipt_invalid'; continue;
          }
          for (const acceptedItem of accepted) for (const admission of admissions.values())
            if (admission.run_id === acceptedItem.run_id && admission.sequence === acceptedItem.sequence) admission.review = acceptedItem.review;
          confirmedInProcess = true;
          let chain = run.state.acknowledged_chain_sha256;
          for (const item of selected) chain = sha(chain + '\n' + item.record.entry_id);
          const last = selected.at(-1).record;
          run.state = { ...run.state, acknowledged_sequence: last.sequence, acknowledged_entry_id: last.entry_id, acknowledged_chain_sha256: chain };
          save(run); // Commit the exact ACK cursor durably before unlinking any payload.
          for (const item of selected) { unlinkSync(join(run.path, item.name)); pending--; bytes -= item.bytes; }
          run.records.splice(0, selected.length); syncDir(run.path); deliveryError = undefined;
        }
        if (run.state.ended && !run.records.length) {
          unlinkSync(join(run.path, 'state.enc')); syncDir(run.path); rmdirSync(run.path); syncDir(root); runs.delete(run.state.run_id);
        }
      }
    } catch { fault = 'transcript_persistence_failed'; }
    finally { flushing = false; if (stopped) key.fill(0); }
  }
  let flushSequence = Promise.resolve();
  function flush(post) {
    const result = flushSequence.then(() => flushBatch(post));
    flushSequence = result.catch(() => {}); return result;
  }
  async function confirmInput(admissionEventId, post) {
    const admission = admissions.get(admissionEventId);
    if (!admission) fail('transcript_admission_missing');
    const deadline = Date.now() + 30000;
    while (!admission.review && Date.now() < deadline) {
      const before = pending;
      await flush(post);
      if (!admission.review && (pending >= before || fault || deliveryError)) fail('transcript_delivery_pending');
    }
    admissions.delete(admissionEventId);
    if (admission.review?.status !== 'allowed') fail(admission.review?.status === 'blocked' ? 'transcript_policy_blocked' : 'transcript_review_pending');
    return true;
  }
  return { capture, finish, flush, assertAvailable, confirmInput,
    status() { return { schema: 1, protocol: TRANSCRIPT_PROTOCOL, pending, bytes, open_runs: [...runs.values()].filter((run) => !run.state.ended).length,
      incomplete_runs: [...runs.values()].filter((run) => !!run.state.incomplete_reason).length,
      error: fault || deliveryError || null, central_delivery_verified: confirmedInProcess && pending === 0 && !fault && !deliveryError,
      model_replayed: false }; },
    close() { stopped = true; if (!flushing) key.fill(0); },
  };
}

// A doctor/backup inspection does not recover, append, delete, acknowledge or use the network.
export function inspectTranscriptJournal(config) {
  function snapshot() {
    const root = directory(config.transcript_outbox), rows = [];
    for (const name of readdirSync(root).sort()) {
      if (!HEX.test(name)) fail('transcript_outbox_invalid');
      const path = directory(join(root, name));
      for (const file of readdirSync(path).sort()) {
        const st = lstatSync(join(path, file));
        rows.push([name, file, st.dev, st.ino, st.size, st.mtimeMs, st.ctimeMs]);
        if (rows.length > 40000) fail('capacity_exceeded');
      }
    }
    return sha(JSON.stringify(rows));
  }
  const before = snapshot(), journal = createTranscriptJournal(config, { readOnly: true });
  try {
    const value = journal.status(), unchanged = before === snapshot();
    return { ...value, status: !unchanged ? 'changing' : value.error ? 'attention' : value.pending ? 'pending' : 'clear',
      queue_snapshot_complete: unchanged && !value.error, network_probed: false, central_delivery_verified: false };
  } finally { journal.close(); }
}
