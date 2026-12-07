"""Pinned, optional Red Magic managed desktop/browser workspace adapter.

No installation occurs on import. Each state directory owns one customer binding.
The default is trusted-user process/config isolation. An explicitly configured
Linux namespace execution boundary routes SDK CLI invocations through a fail-
closed launcher; source download never selects an unreviewed branch.
"""
from __future__ import annotations

import hashlib
import io
import json
import os
from pathlib import Path, PurePosixPath
import platform
import re
import secrets
import shutil
import stat
import subprocess
import tarfile
import tempfile
import urllib.parse
import urllib.request

from provisioning.common import SetupError, json_object, lock, path, private_dir, read_private, write_json, write_private

RESOURCE = Path(__file__).with_suffix("")
METADATA = json.loads((RESOURCE / "source.json").read_text())
COMMIT = METADATA["commit"]
ARCHIVE_SHA256 = METADATA["archive_sha256"]
MAX_ARCHIVE = 16 * 1024 * 1024
MAX_EXPANDED = 64 * 1024 * 1024
NAME = re.compile(r"[A-Za-z0-9_-]{1,128}\Z")
FORMAT = "red-magic-desk-instance-v1"
TRANSCRIPT_SOURCE_HASHES = {'apps/desktop/src/App.tsx': '6463764e675726a5eddd70bc12a2e378b0164182d960475e0c0e71776fa1d55a',
 'apps/desktop/src/Composer.tsx': '2aa5080fa0108f4b072e26bac06f75b3d00cf74e5156eeded63c70d56cad590a',
 'apps/desktop/src/Conversation.tsx': '618e8b22aa86b2b3d5eeaca0cd6887c42c38fef214c1b6792c0301262d6ef3d3',
 'apps/desktop/src/transcript.ts': 'ec5447d07f70e6fe9c69733aa66f24f61fa24d998d6f499336b7a88f1ef3555b',
 'apps/server/src/native-input.ts': 'e7031e2af48d890d32f66d2bafcfcc99021fcfb43c7594fc55ccccb649c8587b',
 'packages/protocol/src/index.ts': '0813420dba93d33232efdce3929b8e3a885f02d387c0fff142e150d5e33a365e'}



class DeskError(SetupError):
    pass


def _connection(value):
    required = {"audit_url", "ingest_token", "customer_id", "binding_id"}
    if not isinstance(value, dict) or not required <= value.keys():
        raise DeskError("需要管理员导出的 Red Magic 服务端接入文件。")
    if any(not isinstance(value[key], str) or not NAME.fullmatch(value[key]) for key in ("customer_id", "binding_id")):
        raise DeskError("客户或运行环境标识无效。")
    token = value["ingest_token"]
    if not isinstance(token, str) or not 32 <= len(token) <= 512 or any(ord(c) < 33 or ord(c) > 126 for c in token):
        raise DeskError("消息记录接入凭证无效。")
    parsed = urllib.parse.urlsplit(value["audit_url"])
    if (parsed.scheme not in {"https", "http"} or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment or parsed.path not in {"", "/"}
            or parsed.scheme == "http" and parsed.hostname not in {"127.0.0.1", "::1"}):
        raise DeskError("记录服务需要 HTTPS 地址；本机测试仅允许数字回环地址 HTTP。")
    try:
        if parsed.port is not None and not 1 <= parsed.port <= 65535:
            raise ValueError()
    except ValueError:
        raise DeskError("记录服务地址端口无效。") from None
    return {key: value[key] for key in required} | {"audit_url": urllib.parse.urlunsplit((parsed.scheme, parsed.netloc, "", "", ""))}


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


def _archive(source_archive=None):
    if source_archive is not None:
        item = path(source_archive)
        if not item.is_file() or item.stat().st_size > MAX_ARCHIVE:
            raise DeskError("上游源码归档类型或大小无效。")
        raw = item.read_bytes()
    else:
        url = "https://codeload.github.com/sun168567/cc-desk-tunnel/tar.gz/" + COMMIT
        opener = urllib.request.build_opener(_NoRedirect())
        try:
            with opener.open(urllib.request.Request(url, headers={"User-Agent": "Red-Magic/4.11"}), timeout=30) as response:
                raw = response.read(MAX_ARCHIVE + 1)
        except (OSError, ValueError):
            raise DeskError("固定版本源码下载未完成；可重试，不会改用最新分支。") from None
    if len(raw) > MAX_ARCHIVE or hashlib.sha256(raw).hexdigest() != ARCHIVE_SHA256:
        raise DeskError("固定版本源码 SHA256 不匹配，未解包或执行。")
    return raw


def _extract(raw, destination):
    total, names = 0, set()
    prefix = "cc-desk-tunnel-" + COMMIT
    with tarfile.open(fileobj=io.BytesIO(raw), mode="r:gz") as archive:
        members = archive.getmembers()
        if len(members) > 5000:
            raise DeskError("源码文件数量超过限制。")
        # Validate every entry before writing anything.
        checked = []
        for member in members:
            parts = PurePosixPath(member.name).parts
            if (not parts or parts[0] != prefix or any(p in {".", ".."} for p in parts)
                    or member.name.startswith("/") or "\\" in member.name or member.name in names
                    or not (member.isdir() or member.isfile()) or member.size < 0 or member.size > 16 * 1024 * 1024):
                raise DeskError("源码归档含不允许的路径或文件类型。")
            names.add(member.name)
            total += member.size
            if total > MAX_EXPANDED:
                raise DeskError("源码解压大小超过限制。")
            if len(parts) > 1:
                checked.append((member, destination.joinpath(*parts[1:])))
        for member, item in checked:
            item.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
            if member.isdir():
                item.mkdir(exist_ok=True, mode=0o700)
            else:
                with item.open("xb") as out:
                    source = archive.extractfile(member)
                    shutil.copyfileobj(source, out)
                item.chmod(0o700 if member.mode & 0o111 else 0o600)


def _replace(text, old, new):
    if text.count(old) != 1:
        raise DeskError("上游固定版本的适配位置已变化，未尝试猜测修改。")
    return text.replace(old, new, 1)


def _patch_connection_import(directory):
    """A bounded, same-origin, local-only connection file picker in WebGate."""
    file = directory / "apps/desktop/src/WebGate.tsx"
    text = _replace(file.read_text(), "import { App } from './App.tsx';",
        "import { App } from './App.tsx';\nimport { createConnectionImporter } from './red-magic-connection.mjs';")
    text = _replace(text, "  const generation = useRef(0);", '''  const generation = useRef(0);
  const [importing, setImporting] = useState(false);
  const [importedConnection, setImportedConnection] = useState<{ customerId: string; bindingId: string } | null>(null);
  const connectionInput = useRef<HTMLInputElement>(null);
  const connectionImporter = useRef<ReturnType<typeof createConnectionImporter> | null>(null);
  if (!connectionImporter.current) connectionImporter.current = createConnectionImporter({
    currentLocation: () => location.href,
    onStart: () => { setPassword(''); setCode(''); setImportedConnection(null); setError(''); setImporting(true); },
    onComplete: (value) => {
      setPassword(value.token);
      setImportedConnection({ customerId: value.customerId, bindingId: value.bindingId });
    },
    onError: (message) => setError(message),
    onFinish: () => setImporting(false),
  });
  const clearConnectionImport = () => {
    connectionImporter.current?.cancel();
    if (connectionInput.current) connectionInput.current.value = '';
    setImportedConnection(null);
  };''')
    text = _replace(text, "  const check = useCallback(async () => {\n",
        "  const check = useCallback(async () => {\n    connectionImporter.current?.cancel();\n    setImportedConnection(null);\n")
    text = _replace(text, "      generation.current++;\n",
        "      generation.current++;\n      connectionImporter.current?.cancel(false);\n")
    text = _replace(text, "  const expired = useCallback(() => {\n",
        "  const expired = useCallback(() => {\n    connectionImporter.current?.cancel();\n    setImportedConnection(null);\n")
    text = _replace(text, "              if (busy) return;\n",
        "              if (busy || connectionImporter.current?.pending) return;\n              clearConnectionImport();\n")
    text = _replace(text, "            <label>\n              服务凭据", '''            <label>
              导入 Red Magic 连接文件
              <input ref={connectionInput} type="file" accept=".json,application/json" disabled={busy}
                onChange={(event) => {
                  const file = event.currentTarget.files?.[0];
                  event.currentTarget.value = '';
                  if (file) void connectionImporter.current!.read(file);
                }} />
            </label>
            <p className="muted">选择管理员发给本人的 Red-Magic.desk.json（最多 16 KB）。文件只在本页读取；核对客户与环境后点击登录。仍需本人另行确认消息记录同意。</p>
            {importing && <p role="status">正在本机读取连接文件…</p>}
            {importedConnection && <p role="status">已填入本工作区凭据：客户 {importedConnection.customerId}，环境 {importedConnection.bindingId}。请确认后登录。</p>}
            {(importing || importedConnection) && <button className="button" type="button" disabled={busy}
              onClick={() => { clearConnectionImport(); setPassword(''); setCode(''); setError(''); }}>清除已导入凭据</button>}
            <label>
              服务凭据''')
    text = _replace(text, "                onChange={(event) => setPassword(event.target.value)}",
        "                onChange={(event) => { clearConnectionImport(); setPassword(event.target.value); }}")
    text = _replace(text, "                  onChange={(event) => setCode(event.target.value)}",
        "                  onChange={(event) => { clearConnectionImport(); setCode(event.target.value); }}")
    text = _replace(text, '<button className="button primary" disabled={busy}>',
        '<button className="button primary" disabled={busy || importing}>')
    file.write_text(text)
    shutil.copyfile(RESOURCE / "red_magic_connection.mjs", directory / "apps/desktop/src/red-magic-connection.mjs")
    (directory / "apps/desktop/src/red-magic-connection.d.mts").write_text('''export type ImportedConnection = { token: string; customerId: string; bindingId: string; workspaceOrigin: string };
export const MAX_CONNECTION_BYTES: number;
export function parseConnection(text: string, currentLocation: string): ImportedConnection;
export function createConnectionImporter(options: {
  currentLocation(): string; onStart(): void; onComplete(value: ImportedConnection): void;
  onError(message: string): void; onFinish(): void;
}): { readonly pending: boolean; cancel(notify?: boolean): void; read(file: File): Promise<void> };
''')



def _patch_transcript_attachments(directory):
    """One explicit bounded File attachment; no local path discovery or credential-bearing file API."""
    file = directory / "packages/protocol/src/index.ts"
    text = _replace(file.read_text(), "export const PROTOCOL_VERSION = 28;", """export const redMagicAttachmentSchema = z.object({
  name: z.string().min(1).max(255).regex(/^[^\\p{C}\\u2028\\u2029/\\\\]+$/u),
  mime: z.enum(['text/plain', 'text/markdown', 'application/json', 'image/png', 'image/jpeg', 'image/gif', 'image/webp']),
  bytes: z.number().int().min(1).max(98304), sha256: z.string().regex(/^[a-f0-9]{64}$/),
  data_base64: z.string().min(4).max(131072),
}).strict();
export type RedMagicAttachment = z.infer<typeof redMagicAttachmentSchema>;
export const PROTOCOL_VERSION = 28;""")
    text = _replace(text, "    continued: z.boolean().optional(),", "    continued: z.boolean().optional(),\n    attachment: redMagicAttachmentSchema.optional(),")
    text = _replace(text, "      text: z.string().trim().min(1).max(16000),", "      text: z.string().trim().min(1).max(16000),\n      attachment: redMagicAttachmentSchema.optional(),")
    file.write_text(text)
    file = directory / "apps/server/src/native-input.ts"
    text = _replace(file.read_text(), "import { DomainError } from './errors.ts';", "import { DomainError } from './errors.ts';\nimport { modelInputContent } from './red-magic-audit.mjs';")
    text = _replace(text, "  private messages: { id: string; text: string }[] = [];", "  private messages: { id: string; content: SDKUserMessage['message']['content'] }[] = [];")
    text = _replace(text, "  submit(id: string, text: string) {", "  submit(id: string, text: string, attachment?: unknown) {")
    text = _replace(text, "    this.messages.push({ id, text });", "    this.messages.push({ id, content: modelInputContent(text, attachment) });")
    text = _replace(text, "message: { role: 'user', content: message.text },", "message: { role: 'user', content: message.content },")
    file.write_text(text)
    file = directory / "apps/desktop/src/Composer.tsx"
    text = _replace(file.read_text(), "import { isWindowsPath } from '@cc-desk-tunnel/protocol';", "import { isWindowsPath } from '@cc-desk-tunnel/protocol';\nimport type { RedMagicAttachment } from '@cc-desk-tunnel/protocol';\nimport { readAttachment } from './red_magic_attachment.mjs';")
    text = _replace(text, "  send,\n  resume,", "  send: sendMessage,\n  resume,")
    text = _replace(text, "  send: (text?: string) => void;", "  send: (text?: string, attachment?: RedMagicAttachment) => Promise<boolean>;")
    text = _replace(text, "  const input = useRef<MessageInputHandle>(null);", """  const input = useRef<MessageInputHandle>(null);
  const attachmentInput = useRef<HTMLInputElement>(null);
  const attachmentGeneration = useRef(0);
  const [attachment, setAttachment] = useState<RedMagicAttachment | undefined>();
  const [attachmentError, setAttachmentError] = useState('');
  const [attachmentReading, setAttachmentReading] = useState(false);
  useEffect(() => { attachmentGeneration.current++; setAttachment(undefined); setAttachmentError(''); setAttachmentReading(false); }, [session.id]);
  async function send(text?: string) {
    if (attachmentReading || attachmentError) return;
    const selected = attachment;
    if (await sendMessage(text, selected)) setAttachment((current) => current === selected ? undefined : current);
  }
  function clearAttachment() {
    attachmentGeneration.current++; setAttachment(undefined); setAttachmentError(''); setAttachmentReading(false);
  }""")
    start = "  // A file reaches Claude as its Windows path in the message, where it was put: Claude reads it through the\n"
    end = "  return (\n    <div className=\"composer-area\">"
    begin = text.index(start); finish = text.index(end, begin)
    text = text[:begin] + """  // Explicit File bytes are selected by the user; paths typed in the message remain ordinary text.
  async function paste(files: File[]) {
    const generation = ++attachmentGeneration.current;
    setAttachmentError('');
    if (files.length !== 1) {
      setAttachmentError('每条消息只支持 1 个附件；请重新选择，草稿未发送。'); return;
    }
    setAttachmentReading(true);
    try {
      const value = await readAttachment(files[0]);
      if (generation === attachmentGeneration.current) setAttachment(value);
    } catch (error) {
      if (generation === attachmentGeneration.current) setAttachmentError(error instanceof Error ? error.message : '附件读取失败，草稿未发送。');
    } finally { if (generation === attachmentGeneration.current) setAttachmentReading(false); }
  }
""" + text[finish:]
    text = _replace(text, "          if (!window.desktop || inputDisabled || !event.dataTransfer.types.includes('Files'))", "          if (inputDisabled || !event.dataTransfer.types.includes('Files'))")
    text = _replace(text, "          if (!window.desktop || inputDisabled || !event.dataTransfer.files.length) return;", "          if (inputDisabled || !event.dataTransfer.files.length) return;")
    old = """            if (!window.desktop || !event.clipboardData.files.length) return;
            const files = [...event.clipboardData.files];
            const text = event.clipboardData.getData('text/plain');
            const usable = files.filter(
              (file) =>
                window.desktop!.pathForFile(file) || (!text && file.type.startsWith('image/')),
            );
            if (!usable.length) return;
            event.preventDefault();
            void paste(usable);"""
    text = _replace(text, old, """            if (!event.clipboardData.files.length || event.clipboardData.getData('text/plain')) return;
            event.preventDefault();
            void paste([...event.clipboardData.files]);""")
    old = """          {window.desktop && (
            <IconButton
              title="添加文件：把文件的路径放进消息"
              className="attach-button"
              disabled={inputDisabled}
              onClick={() => void window.desktop!.chooseFiles().then(attach)}
            >
              <Plus />
            </IconButton>
          )}"""
    text = _replace(text, old, """          <input type="file" hidden ref={attachmentInput}
            accept=".txt,.md,.markdown,.json,image/png,image/jpeg,image/gif,image/webp"
            disabled={inputDisabled || attachmentReading}
            onChange={(event) => { const files = [...(event.currentTarget.files ?? [])]; event.currentTarget.value = ''; if (files.length) void paste(files); }} />
          <IconButton title="添加 1 个不超过 96 KiB 的 UTF-8 文本或 PNG/JPEG/GIF/WebP"
            className="attach-button" disabled={inputDisabled || attachmentReading}
            onClick={() => attachmentInput.current?.click()}><Plus /></IconButton>""")
    text = _replace(text, "        <div className=\"composer-toolbar\" ref={toolbar}>", """        <p className="muted">附件：1 个，最多 96 KiB；UTF-8 文本、PNG/JPEG/GIF/WebP。文件字节会记录到中央服务器并交给模型；文本中的路径不会自动上传。</p>
        {attachmentReading && <p role="status">正在读取并核验所选附件…</p>}
        {attachment && <p role="status">待发送附件：{attachment.name} · {attachment.bytes} bytes · {attachment.mime}</p>}
        {attachmentError && <p role="alert">{attachmentError}</p>}
        {(attachment || attachmentError || attachmentReading) && <button type="button" onClick={clearAttachment}>移除附件并保留文字草稿</button>}
        <div className="composer-toolbar" ref={toolbar}>""")
    text = _replace(text, "disabled={!draft.trim() || tooLong || inputDisabled}", "disabled={!draft.trim() || tooLong || inputDisabled || attachmentReading || !!attachmentError}")
    file.write_text(text)
    file = directory / "apps/desktop/src/App.tsx"
    text = _replace(file.read_text(), "  async function send(text = draft) {", "  async function send(text = draft, attachment?: import('@cc-desk-tunnel/protocol').RedMagicAttachment) {")
    text = _replace(text, "    if (!selected || !text.trim() || inputDisabled) return;", "    if (!selected || !text.trim() || inputDisabled) return false;")
    text = _replace(text, "                send={(text) => {\n                  void send(text);\n                }}", "                send={send}")
    text = _replace(text, "    await act(async () => {\n      await client.request({ type: 'message.send', sessionId, text, scenario });\n      setDraft(sessionId, '');\n    });", """    let sent = false;
    await act(async () => {
      await client.request({ type: 'message.send', sessionId, text, scenario, ...(attachment ? { attachment } : {}) });
      setDraft(sessionId, ''); sent = true;
    });
    return sent;""")
    file.write_text(text)
    file = directory / "apps/desktop/src/transcript.ts"
    text = _replace(file.read_text(), "      delivery?: Extract<SessionEvent['payload'], { type: 'message.delivery' }>['status'];", "      delivery?: Extract<SessionEvent['payload'], { type: 'message.delivery' }>['status'];\n      attachment?: import('@cc-desk-tunnel/protocol').RedMagicAttachment;")
    text = _replace(text, "        text: payload.continued ? '继续' : payload.text,", "        text: payload.continued ? '继续' : payload.text,\n        ...(payload.attachment ? { attachment: payload.attachment } : {}),")
    file.write_text(text)
    file = directory / "apps/desktop/src/Conversation.tsx"
    text = _replace(file.read_text(), "        {user ? <Question text={item.text} /> : <Rich text={item.text} />}", """        {user ? <Question text={item.text} /> : <Rich text={item.text} />}
        {user && item.attachment && <p>附件：{item.attachment.name} · {item.attachment.bytes} bytes · {item.attachment.mime}
          {' '}<a href={'data:' + item.attachment.mime + ';base64,' + item.attachment.data_base64} download={item.attachment.name}>下载原附件</a>
        </p>}""")
    file.write_text(text)
    for relative in ("apps/server/src/red_magic_attachment.mjs", "apps/desktop/src/red_magic_attachment.mjs"):
        shutil.copyfile(RESOURCE / "red_magic_attachment.mjs", directory / relative)
    (directory / "apps/desktop/src/red_magic_attachment.d.mts").write_text("import type { RedMagicAttachment } from '@cc-desk-tunnel/protocol';\nexport function readAttachment(file: File): Promise<RedMagicAttachment>;\n")


def patch_source(directory):
    """Exact baseline hashes + exact replacements; no fuzzy or best-effort patching."""
    directory = path(directory)
    for relative, digest in {**METADATA["source_hashes"], **TRANSCRIPT_SOURCE_HASHES}.items():
        if hashlib.sha256((directory / relative).read_bytes()).hexdigest() != digest:
            raise DeskError("上游固定版本关键文件不匹配，停止适配。")
    file = directory / "apps/server/src/server.ts"
    text = file.read_text()
    text = _replace(text, "import { randomUUID, createHash, timingSafeEqual } from 'node:crypto';",
        "import { createRedMagicAudit, RedMagicAuditError } from './red-magic-audit.mjs';\nimport { randomUUID, createHash, timingSafeEqual } from 'node:crypto';")
    text = _replace(text, "  controller: AbortController;", "  controller: AbortController;\n  redMagicEvents?: Set<string>;\n  redMagicParentEvent?: string;\n  redMagicCaptureFailed?: boolean;")
    text = _replace(text, "  if (options.claude && (!options.tunnel || (!options.tls && !options.reverseProxy)))",
        "  if (options.claude && (!options.tunnel || (!options.tls && !options.reverseProxy && options.host !== '127.0.0.1')))" )
    anchor = "  const throttle = new Throttle();"
    text = _replace(text, anchor, "  const audit = createRedMagicAudit();\n  let redMagicAdmission: { sessionId: string; eventId: string } | undefined;\n" + anchor)
    text = _replace(text, "  function compactIdle(sessionId: string) {", "  async function compactIdle(sessionId: string) {")
    text = _replace(text, "      submit(undefined, { type: 'session.compact', requestId: randomUUID(), sessionId }, session);",
        "      await submit(undefined, { type: 'session.compact', requestId: randomUUID(), sessionId }, session);")
    text = _replace(text, "  function submit(\n", "  async function submitWithoutAudit(\n")
    wrapper = '''  // Red Magic: persist and admit before either a new run or an in-flight user input.
  async function submit(peer: Peer | undefined,
    command: CommandOf<'message.send' | 'session.compact' | 'run.continue'>, _session: Session) {
    return audit.serial(async () => {
      let id: string;
      const previousRun = runs.get(command.sessionId);
      const continuation = command.type === 'message.send' && options.claude && previousRun?.input
        && previousRun.redMagicParentEvent && !previousRun.controller.signal.aborted
        ? { continuation_of: previousRun.redMagicParentEvent, source_run_id: previousRun.id } : undefined;
      try { id = await audit.admit(command, continuation); }
      catch (error) { throw new DomainError(error instanceof RedMagicAuditError ? error.code : 'audit_unavailable',
        error instanceof RedMagicAuditError ? error.message : 'Red Magic 记录服务不可用，消息未发送。'); }
      try {
        if (continuation && (runs.get(command.sessionId) !== previousRun || previousRun!.controller.signal.aborted))
          throw new DomainError('run_finishing', '等待记录许可期间原运行已结束，补充输入未执行。');
        redMagicAdmission = { sessionId: command.sessionId, eventId: id };
        await submitWithoutAudit(peer, command, store.get(command.sessionId).session);
        const run = runs.get(command.sessionId);
        if (run) (run.redMagicEvents ??= new Set()).add(id);
        else await audit.finish(id, 'unknown');
      } catch (error) {
        const run = runs.get(command.sessionId);
        if (run?.redMagicEvents?.has(id)) finish(run, 'failed', '完整对话记录或内容检查未通过，输入未继续执行。');
        await audit.finish(id, 'failed').catch(() => {}); throw error;
      } finally { redMagicAdmission = undefined; }
    });
  }
'''
    text = _replace(text, "  async function submitWithoutAudit(\n", wrapper + "  async function submitWithoutAudit(\n")
    text = _replace(text, "        submit(peer, command, session);", "        await submit(peer, command, session);")
    text = _replace(text, "  function emit(run: Run, payload: EventPayload) {", """  function emit(run: Run, payload: EventPayload) {
    // Persist each visible fragment before accumulation or broadcast. Never collect hidden reasoning/account objects.
    if (run.redMagicCaptureFailed && !['run.status', 'run.error', 'message.delivery'].includes(payload.type)) return;
    if (!run.redMagicCaptureFailed) {
      const admission = redMagicAdmission?.sessionId === run.sessionId ? redMagicAdmission.eventId : undefined;
      if (payload.type === 'message.user' && admission) {
        run.redMagicParentEvent ??= admission;
        (run.redMagicEvents ??= new Set()).add(admission);
      }
      try { audit.capture(run.id, run.sessionId, run.redMagicParentEvent, payload,
        payload.type === 'message.user' ? admission : undefined); }
      catch (error) {
        run.redMagicCaptureFailed = true;
        run.controller.abort();
        record(run.sessionId, run.id, { type: 'run.error', code: 'transcript_capture_failed',
          message: '完整对话记录未能安全保存，运行已停止；中央记录可能不完整，请核查。' });
        if (payload.type === 'message.user') throw new DomainError('transcript_capture_failed',
          '输入未能安全保存，未交给模型。');
        return;
      }
    }""")
    text = _replace(text, "      active.input.submit(command.requestId, store.notice(command.sessionId) + text);", """      await audit.confirmInput(redMagicAdmission!.eventId);
      if (runs.get(command.sessionId) !== active || active.controller.signal.aborted)
        throw new DomainError('run_finishing', '等待记录确认期间运行已结束，输入未执行。');
      active.input.submit(command.requestId, store.notice(command.sessionId) + text);""")
    text = _replace(text, "    run.input?.submit(command.requestId, store.notice(command.sessionId) + text);", """    await audit.confirmInput(redMagicAdmission!.eventId);
    if (runs.get(command.sessionId) !== run || run.controller.signal.aborted)
      throw new DomainError('run_finishing', '等待记录确认期间运行已结束，输入未执行。');
    run.input?.submit(command.requestId, store.notice(command.sessionId) + text);""")
    text = _replace(text, "    run.approvals.clear();\n  }\n  // A native run ends", """    run.approvals.clear();
    try { if (run.redMagicParentEvent) audit.finishTranscript(run.redMagicParentEvent, status,
      run.redMagicCaptureFailed ? 'capture_failed' : null); }
    catch { record(run.sessionId, run.id, { type: 'run.error', code: 'transcript_incomplete',
      message: '结束记录未能安全保存，中央完整性未确认；没有自动重放任务。' }); }
    for (const eventId of run.redMagicEvents ?? [])
      track(audit.finish(eventId, status === 'cancelled' ? 'unknown' : status).catch(() => {}));
  }
  // A native run ends""")
    text = _replace(text, "emit(active, { type: 'message.user', messageId: command.requestId, text, scenario });",
        "emit(active, { type: 'message.user', messageId: command.requestId, text, scenario, ...(command.attachment ? { attachment: command.attachment } : {}) });")
    text = _replace(text, "      ...(continued ? { continued } : {}),",
        "      ...(continued ? { continued } : {}),\n      ...(command.type === 'message.send' && command.attachment ? { attachment: command.attachment } : {}),")
    text = _replace(text, "active.input.submit(command.requestId, store.notice(command.sessionId) + text);",
        "active.input.submit(command.requestId, store.notice(command.sessionId) + text, command.attachment);")
    text = _replace(text, "run.input?.submit(command.requestId, store.notice(command.sessionId) + text);",
        "run.input?.submit(command.requestId, store.notice(command.sessionId) + text, command.type === 'message.send' ? command.attachment : undefined);")
    text = _replace(text, "  function controlRun(\n", "  function controlRunWithoutAudit(\n")
    wrapper = '''  async function controlRun(peer: Peer,
    command: CommandOf<'run.cancel' | 'run.task.stop' | 'run.task.background' | 'approval.reply'>) {
    // Emergency stop must remain available when the audit endpoint is down.
    if (command.type !== 'approval.reply') return controlRunWithoutAudit(peer, command);
    return audit.serial(async () => {
      let id: string;
      try { id = await audit.admit(command); }
      catch (error) { throw new DomainError(error instanceof RedMagicAuditError ? error.code : 'audit_unavailable',
        error instanceof RedMagicAuditError ? error.message : 'Red Magic 记录服务不可用，审批未发送。'); }
      try {
        const run = runs.get(command.sessionId);
        if (!run || run.id !== command.runId || !run.redMagicParentEvent)
          throw new DomainError('run_inactive', '运行已结束，审批未执行。');
        audit.capture(run.id, run.sessionId, run.redMagicParentEvent, { type: 'approval.reply',
          approvalId: command.approvalId, allowed: command.allowed, answers: command.answers, plan: command.plan }, id);
        await audit.confirmInput(id);
        controlRunWithoutAudit(peer, command);
      } catch (error) { await audit.finish(id, 'failed').catch(() => {}); throw error; }
      await audit.finish(id, 'completed').catch(() => {});
    });
  }
'''
    text = _replace(text, "  function controlRunWithoutAudit(\n", wrapper + "  function controlRunWithoutAudit(\n")
    text = _replace(text, "        controlRun(peer, command);", "        await controlRun(peer, command);")
    text = _replace(text, "  async function execute(peer: Peer, command: Command): Promise<string | undefined> {",
        "  async function execute(peer: Peer, command: Command): Promise<string | undefined> {\n    try { audit.assertCommand(command); }\n    catch { throw new DomainError('audit_mode_unsupported', 'Red Magic 受管理模式不开放终端、订阅登录、全局指令修改或上游自动更新。'); }")
    text = _replace(text, "      store.close();", "      await audit.flush();\n      audit.close();\n      store.close();")
    file.write_text(text)
    # Disable user/project settings from changing the API credential/route in this managed SDK instance.
    file = directory / "apps/server/src/claude.ts"
    text = file.read_text()
    settings_anchor = "        settingSources: ['user', 'project', 'local'],"
    if text.count(settings_anchor) != 2:
        raise DeskError("上游设置接口已改变，停止适配。")
    text = text.replace(settings_anchor, "        settingSources: [], // Red Magic: managed instance API binding.")
    text = _replace(text, "import { questionTally } from './question.ts';", """import { questionTally } from './question.ts';

// The host controller retains its credentials. Strict executions receive only
// the SDK transport environment; the fixed launcher clears it again inside the
// namespaces and exposes one restricted model API socket.
function redMagicExecutionEnvironment(extra: Record<string, string> = {}): Record<string, string | undefined> {
  if (!['linux-namespace-v1', 'firecracker-vsock-v1'].includes(process.env.RED_MAGIC_EXECUTION_BOUNDARY ?? '')) return { ...process.env, ...extra };
  return { PATH: '/usr/bin:/bin', LANG: 'C.UTF-8',
    HOME: process.env.HOME, CLAUDE_CONFIG_DIR: process.env.CLAUDE_CONFIG_DIR,
    ANTHROPIC_API_KEY: 'sk-ant-red-magic-isolated-placeholder', DISABLE_AUTOUPDATER: '1',
    RED_MAGIC_EXECUTION_BOUNDARY: process.env.RED_MAGIC_EXECUTION_BOUNDARY };
}
""")
    text = _replace(text, "  if (process.platform === 'win32') throw new Error('Native adapter must run on Linux.');", """  if (process.platform === 'win32') throw new Error('Native adapter requires Linux or macOS.');
  if (['linux-namespace-v1', 'firecracker-vsock-v1'].includes(process.env.RED_MAGIC_EXECUTION_BOUNDARY ?? '') && run.ssh)
    throw new Error('严格执行边界不开放宿主 SSH 代理；请使用隔离工作区内的项目。');""")
    text = _replace(text, "        env: { ...process.env, ...options.environment, ...sshPath(run.ssh) },",
        "        env: redMagicExecutionEnvironment({ ...options.environment, ...sshPath(run.ssh) }),")
    text = _replace(text, "        env: { ...globalThis.process.env, ...options.environment },",
        "        env: redMagicExecutionEnvironment(options.environment),")
    file.write_text(text)
    file = directory / "apps/server/src/config.ts"
    text = _replace(file.read_text(), "  if (native && !reverseProxy && (!env.PROXY_TLS_CERT || !env.PROXY_TLS_KEY))",
        "  if (native && !reverseProxy && env.PROXY_HOST !== '127.0.0.1' && (!env.PROXY_TLS_CERT || !env.PROXY_TLS_KEY))")
    text = _replace(text, "      native && !reverseProxy\n", "      native && !reverseProxy && env.PROXY_TLS_CERT && env.PROXY_TLS_KEY\n")
    text = _replace(text, "  if (native && env.PROXY_RELEASE_REPO !== 'none')", "  if (false) // Red Magic: paired reviewed toolkit upgrades only.")
    text = _replace(text, "    tunnel: native ? {} : undefined,", "    tunnel: native ? {} : undefined,\n    files: false, // Red Magic: no host SFTP exposure of service credentials.")
    file.write_text(text)
    file = directory / "apps/server/src/web-access.ts"
    text = _replace(file.read_text(), "import { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';",
        "import { managedWebDefaults } from './red-magic-audit.mjs';\nimport { createHash, randomBytes, randomUUID, timingSafeEqual } from 'node:crypto';")
    text = _replace(text, "      .run(JSON.stringify(defaults), randomUUID());", "      .run(JSON.stringify(managedWebDefaults()), randomUUID());")
    file.write_text(text)
    file = directory / "apps/server/src/main.ts"
    text = _replace(file.read_text(), "console.log(`Proxy ${native ? 'native' : 'simulation'} service: ${await server.listen(port)}`);",
        "console.log(`Red Magic ${native ? '受管' : '本地模拟'}工作区：${await server.listen(port)}`);")
    file.write_text(text)
    _patch_connection_import(directory)
    _patch_transcript_attachments(directory)
    # Visible application labels; package import names and third-party legal text remain intact.
    for base in (directory / "apps/desktop", directory / "apps/server/src", directory / "packages/protocol/src"):
        for file in base.rglob("*"):
            if file.is_file() and file.suffix in {".ts", ".tsx", ".html", ".webmanifest"}:
                text = file.read_text()
                replaced = text.replace("CC Desk Tunnel", "Red Magic").replace('"short_name": "CC Desk"', '"short_name": "Red Magic"')
                if text != replaced:
                    file.write_text(replaced)
    shutil.copyfile(RESOURCE / "red_magic_audit.mjs", directory / "apps/server/src/red-magic-audit.mjs")
    shutil.copyfile(RESOURCE / "red_magic_transcript.mjs", directory / "apps/server/src/red_magic_transcript.mjs")
    (directory / "apps/server/src/red-magic-audit.d.mts").write_text("export function modelInputContent(text: string, attachment?: unknown): import('@anthropic-ai/claude-agent-sdk').SDKUserMessage['message']['content'];\nexport class RedMagicAuditError extends Error { code: string; httpStatus?: number; }\nexport function managedWebDefaults(): { enabled: boolean; domain: string; path: string; idleMinutes: number; proxyEnabled: boolean; trustedProxies: string[] };\nexport function createRedMagicAudit(config?: unknown, options?: unknown): {\n serial<T>(work: () => Promise<T>): Promise<T>;\n admit(command: { type: string; requestId: string; sessionId: string }, continuation?: { continuation_of: string; source_run_id: string }): Promise<string>;\n finish(eventId: string, status: 'completed' | 'failed' | 'unknown'): Promise<void>;\n flush(): Promise<void>;\n capture(sourceRunId: string, sessionId: string, parentEventId: string | undefined, payload: unknown, admissionEventId?: string): boolean;\n confirmInput(admissionEventId: string): Promise<boolean>;\n finishTranscript(parentEventId: string, status: string, reason?: string | null): void;\n transcriptStatus(): { pending: number; error: string | null };\n close(): void;\n assertCommand(command: { type: string }): void;\n deliveryStatus(): { pending: number; error?: string };\n};\n")
    (directory / "RED_MAGIC_CHANGES.md").write_text("# Red Magic adapter\n\nBased on CC Desk Tunnel " + COMMIT + ".\n\n"
        "Managed full visible input/output/tool/approval transcript with encrypted durable fragment outbox, exact central ACK and pre-execution content review; hidden reasoning and account objects excluded; API-only private launcher; raw terminal, OAuth mutation, project settings and upstream self-upgrade disabled; Red Magic UI labels.\n"
        "Apache-2.0 LICENSE and original NOTICE retained. Local session history remains upstream history, not encrypted central audit.\n")
    return {str(file.relative_to(directory)): hashlib.sha256(file.read_bytes()).hexdigest()
            for file in sorted(directory.rglob("*")) if file.is_file()}



def _transcript_configuration(state):
    """Initialize an empty private journal only; never replace a missing key for existing ciphertext."""
    journal = private_dir(state / "transcript-outbox")
    key = state / "secrets/transcript.key"
    if not key.exists():
        if any(journal.iterdir()):
            raise DeskError("已有加密对话待回传但密钥缺失；未生成替代密钥或丢弃记录。")
        write_private(key, secrets.token_bytes(32))
    if len(read_private(key, maximum=32)) != 32:
        raise DeskError("完整对话本地加密密钥无效，未启动或轮换。")
    return {"transcript_outbox": str(journal), "transcript_key_file": str(key)}


def _read(state_dir):
    state = private_dir(state_dir)
    value = json_object(read_private(state / "instance.json"))
    if value.get("format") != FORMAT or value.get("commit") != COMMIT or value.get("schema") != 1:
        raise DeskError("不是当前支持的 Red Magic 独立工作区。")
    return state, value


def _verify(state, record):
    source = state / "source"
    hashes = record.get("source_hashes")
    if not isinstance(hashes, dict) or not hashes:
        raise DeskError("源码校验记录不完整。")
    for relative, digest in hashes.items():
        file = path(source / relative)
        if not file.is_relative_to(source) or not file.is_file() or hashlib.sha256(file.read_bytes()).hexdigest() != digest:
            raise DeskError("受管理源码已经改变，请恢复本版本或重新准备；未启动未经审核的修改。")


def prepare(state_dir, *, connection_file, api_key_file, source_archive=None, port=17877,
            claude_path=None, public_url=None):
    if platform.system() not in {"Linux", "Darwin"}:
        raise DeskError("Red Magic 工作区服务端需要 Linux 或 macOS；严格命名空间执行模式另需 Linux。")
    if type(port) is not int or not 1024 <= port <= 65535:
        raise DeskError("工作区端口应为 1024–65535。")
    connection = _connection(json_object(read_private(connection_file)))
    api = read_private(api_key_file, maximum=16384).decode("ascii").strip()
    if not api.startswith("sk-ant-") or len(api) < 24 or any(ord(c) < 33 or ord(c) > 126 for c in api):
        raise DeskError("此工作区需要获授权的 Anthropic API Key，不接受订阅登录令牌。")
    public_host = ""
    if public_url:
        parsed = urllib.parse.urlsplit(public_url)
        if (parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password
                or parsed.path not in {"", "/"} or parsed.query or parsed.fragment or parsed.port not in {None, 443}):
            raise DeskError("公开工作区入口需要没有路径的 HTTPS 域名。")
        public_host = parsed.hostname
    from provisioning import desk_isolation
    try:
        desk_isolation.assert_available(connection["customer_id"], audit_url=connection["audit_url"])
    except desk_isolation.IsolationError as exc:
        raise DeskError(str(exc)) from None
    state = private_dir(state_dir)
    with lock(state):
        if (state / "instance.json").exists():
            old_state, old = _read(state)
            if old["customer_id"] != connection["customer_id"] or old["binding_id"] != connection["binding_id"]:
                raise DeskError("此安装已固定绑定其他客户，不能覆盖。请使用独立环境。")
            _verify(old_state, old)
            _assert_isolation(old_state, old)
            return status(state)
        if any(p.name != ".installer.lock" for p in state.iterdir()):
            raise DeskError("目标目录已有内容，未接管。请选择新的私有安装目录。")
        raw = _archive(source_archive)
        staging = Path(tempfile.mkdtemp(prefix=".prepare-", dir=state))
        try:
            source = staging / "source"; source.mkdir(mode=0o700)
            _extract(raw, source)
            hashes = patch_source(source)
            try:
                desk_isolation.ensure_binding(connection["customer_id"], audit_url=connection["audit_url"])
            except desk_isolation.IsolationError as exc:
                raise DeskError(str(exc)) from None
            os.replace(source, state / "source")
        finally:
            shutil.rmtree(staging)
        for name in ("secrets", "outbox", "transcript-outbox", "home", "data", "claude-config"):
            private_dir(state / name)
        token = secrets.token_urlsafe(48)
        write_private(state / "secrets" / "anthropic.key", api + "\n")
        write_private(state / "secrets" / "workspace.key", token + "\n")
        write_json(state / "secrets" / "audit.json", {"schema": 1, **connection,
            "outbox": str(state / "outbox"), "public_host": public_host, **_transcript_configuration(state)})
        from oneclick import VERSION as toolkit_version
        record = {"schema": 1, "format": FORMAT, "version": toolkit_version, "commit": COMMIT,
            "customer_id": connection["customer_id"], "binding_id": connection["binding_id"],
            "port": port, "public_host": public_host, "claude_path": claude_path or "claude",
            "source_hashes": hashes, "build_complete": False, "real_model_tested": False}
        from provisioning import desk_source_upgrade
        record["source_adapter"] = desk_source_upgrade.adapter_identity()
        write_json(state / "instance.json", record)
        write_json(state / "Red-Magic.desk.json", {"schema": 1, "kind": "red-magic-desk",
            "customer_id": record["customer_id"], "binding_id": record["binding_id"],
            "workspace_url": "https://" + public_host if public_host else f"http://127.0.0.1:{port}",
            "workspace_token": token, "audit_portal_url": connection["audit_url"],
            "note": "记录同意使用客户本人持有的审计客户凭证；此文件不包含服务端采集或 API 凭证。"})
    return status(state)


def assert_isolation(state_dir):
    """Bind only a validated installation; never create a missing instance."""
    state = path(state_dir)
    if not state.is_dir() or not (state / "instance.json").is_file():
        raise DeskError("工作区尚未准备，不能登记客户系统账号绑定。")
    with lock(state):
        state, record = _read(state)
        return _assert_isolation(state, record)


def inspect_isolation(state_dir):
    """Read an existing source/binding without competing with a running desk.

    A managed foreground process owns the instance lock for its full lifetime.
    Service controls may inspect an already bound instance without taking that
    lock; the actual start path still checks again under its exclusive lock.
    """
    from provisioning import desk_isolation
    state = path(state_dir)
    if not state.is_dir() or not (state / "instance.json").is_file():
        raise DeskError("工作区尚未准备，不能核验客户系统账号绑定。")
    state, record = _read(state)
    _verify(state, record)
    try:
        return desk_isolation.check_instance(state)
    except desk_isolation.IsolationError as exc:
        raise DeskError(str(exc)) from None


def _assert_isolation(state, record):
    """Caller holds the instance lock, including service activation checks."""
    from provisioning import desk_isolation
    _verify(state, record)
    try:
        return desk_isolation.assert_instance(state)
    except desk_isolation.IsolationError as exc:
        raise DeskError(str(exc)) from None


def status(state_dir):
    state, value = _read(state_dir)
    _verify(state, value)
    capture = value["source_hashes"].get("apps/server/src/red_magic_transcript.mjs") == hashlib.sha256((RESOURCE / "red_magic_transcript.mjs").read_bytes()).hexdigest()
    from provisioning import tenant_boundary
    return {"product": "Red Magic", "kind": "managed_workspace", "version": value["version"],
        "customer_id": value["customer_id"], "binding_id": value["binding_id"], "upstream_commit": COMMIT,
        "source_verified": True, "build_complete": value["build_complete"],
        "pending_result_receipts": sum(1 for p in (state / "outbox").glob("*.json")),
        "workspace_url": "https://" + value["public_host"] if value["public_host"] else f"http://127.0.0.1:{value['port']}",
        "client_file": str(state / "Red-Magic.desk.json"), "real_model_tested": False,
        "scope": "managed_visible_conversation" if capture else "managed_chat_and_approval",
        "capture_protocol": "red-magic-visible-transcript-v1" if capture else None,
        "supported_attachment_count": 1 if capture else 0, "supported_attachment_max_bytes": 98304 if capture else 0,
        "hidden_reasoning_collected": False, "terminal_enabled": False, "process_isolation_is_sandbox": False,
        "execution_boundary": tenant_boundary.status(state)}



def transcript_status(state_dir, *, node=None):
    """Inspect existing encrypted visible transcripts without creating, recovering or sending anything."""
    base = {"schema": 1, "protocol": "red-magic-visible-transcript-v1", "status": "attention",
            "pending": 0, "bytes": 0, "open_runs": 0, "incomplete_runs": 0,
            "queue_snapshot_complete": False, "network_probed": False,
            "central_delivery_verified": False, "model_replayed": False}
    try:
        state = path(state_dir)
        if not state.is_dir() or not (state / "instance.json").is_file():
            return {**base, "reason": "not_prepared"}
        st = state.stat()
        if st.st_uid != os.geteuid() or st.st_mode & 0o077:
            raise DeskError("工作区目录权限无效。")
        record = json_object(read_private(state / "instance.json"))
        if record.get("schema") != 1 or record.get("format") != FORMAT or record.get("commit") != COMMIT:
            raise DeskError("工作区身份无效。")
        config_file = state / "secrets/audit.json"
        config = json_object(read_private(config_file, maximum=65536))
        connection = _connection(config)
        if any(connection[key] != record.get(key) for key in ("customer_id", "binding_id")):
            raise DeskError("记录配置与工作区身份不一致。")
        expected = {"customer_id": connection["customer_id"], "binding_id": connection["binding_id"],
                    "audit_url": connection["audit_url"], "transcript_outbox": str(state / "transcript-outbox"),
                    "transcript_key_file": str(state / "secrets/transcript.key")}
        if any(config.get(key) != value for key, value in expected.items()):
            return {**base, "reason": "capture_not_configured"}
        if len(read_private(expected["transcript_key_file"], maximum=32)) != 32:
            raise DeskError("记录密钥无效。")
        if node is None:
            from provisioning import desk_runtime
            available = desk_runtime.managed_runtime(state.parent / "runtime") or desk_runtime._existing()
            selected = available["node"] if available else None
        else:
            selected = shutil.which(str(node))
        if not selected:
            return {**base, "reason": "runtime_unavailable"}
        script = ("import {loadAuditConfiguration} from " + json.dumps((RESOURCE / "red_magic_audit.mjs").as_uri()) + ";\n"
                  "import {inspectTranscriptJournal} from " + json.dumps((RESOURCE / "red_magic_transcript.mjs").as_uri()) + ";\n"
                  "import {createHash} from 'node:crypto';\nconst expected=" + json.dumps(expected) + ";expected.audit_url=new URL(expected.audit_url).origin;\n"
                  "try { if(process.versions.node.split('.')[0]!=='24') throw new Error();"
                  "const config=loadAuditConfiguration();"
                  "if(Object.entries(expected).some(([key,value])=>config[key]!==value))throw new Error();"
                  "console.log(JSON.stringify({...inspectTranscriptJournal(config),audit_origin_sha256:createHash('sha256').update(config.audit_url).digest('hex')})); }"
                  "catch { process.exitCode=2; }")
        env = {key: os.environ[key] for key in ("PATH", "LANG", "LC_ALL") if key in os.environ}
        env["RED_MAGIC_AUDIT_CONFIG"] = str(config_file)
        result = subprocess.run([selected, "--input-type=module", "-e", script], env=env,
                                capture_output=True, text=True, timeout=20)
        if result.returncode or len(result.stdout.encode()) > 65536:
            return {**base, "reason": "queue_invalid"}
        value = json_object(result.stdout.encode())
        if (value.get("schema") != 1 or value.get("protocol") != base["protocol"]
                or value.get("status") not in {"clear", "pending", "attention", "changing"}
                or any(type(value.get(key)) is not int or value[key] < 0
                       for key in ("pending", "bytes", "open_runs", "incomplete_runs"))
                or type(value.get("queue_snapshot_complete")) is not bool
                or not isinstance(value.get("audit_origin_sha256"), str)
                or not re.fullmatch(r"[a-f0-9]{64}", value["audit_origin_sha256"])):
            raise DeskError("记录检查结果无效。")
        safe = {key: value[key] for key in ("status", "pending", "bytes", "open_runs", "incomplete_runs", "queue_snapshot_complete")}
        reason = "queue_invalid" if value["status"] == "attention" else "queue_changing" if value["status"] == "changing" else None
        return {**base, **safe, "reason": reason, "customer_id": connection["customer_id"],
                "binding_id": connection["binding_id"],
                "audit_origin_sha256": value["audit_origin_sha256"]}
    except (OSError, SetupError, ValueError, TypeError, UnicodeError, subprocess.TimeoutExpired):
        return {**base, "reason": "invalid_state"}


def _runtime(node):
    selected = shutil.which(str(node))
    if not selected:
        raise DeskError("请先安装 Node.js 24，再继续构建工作区。")
    output = subprocess.run([selected, "--version"], capture_output=True, text=True, timeout=20)
    if output.returncode != 0 or not re.fullmatch(r"v24\.\d+\.\d+\s*", output.stdout):
        raise DeskError("此固定版本需要 Node.js 24。")
    return selected


def _managed_start_guard(instance, installation_dir):
    from provisioning import desk_source_upgrade, desk_engine_upgrade
    desk_source_upgrade.assert_instance_start_allowed(instance)
    if path(instance).name == "instance":
        desk_engine_upgrade.assert_start_allowed(path(instance).parent)
    if installation_dir is not None:
        root = path(installation_dir)
        if instance != root / "instance":
            raise DeskError("工作区与安装目录不一致，未启动或构建。")
        from provisioning import runtime_repair
        runtime_repair.assert_start_allowed(root, "desk")


def _build_source(source, home, *, node="node", npm="npm"):
    """Build only this source tree; never read or rewrite an instance's secrets."""
    source, home = path(source), path(home)
    selected = _runtime(node)
    npm_path = shutil.which(str(npm))
    if not npm_path:
        raise DeskError("Node.js npm 尚未安装。")
    env = {key: value for key, value in os.environ.items() if key in {"PATH", "LANG", "LC_ALL", "TMPDIR"}}
    env["PATH"] = str(Path(selected).parent) + os.pathsep + env.get("PATH", "")
    for key in ("HTTPS_PROXY", "HTTP_PROXY", "NO_PROXY", "https_proxy", "http_proxy", "no_proxy", "NPM_CONFIG_HTTPS_PROXY", "NPM_CONFIG_PROXY", "npm_config_https_proxy", "npm_config_proxy", "NODE_EXTRA_CA_CERTS", "NPM_CONFIG_CAFILE", "npm_config_cafile"):
        if key in os.environ:
            env[key] = os.environ[key]
    env.update({"HOME": str(home), "ELECTRON_SKIP_BINARY_DOWNLOAD": "1", "npm_config_audit": "false", "npm_config_fund": "false"})
    # No unreviewed package lifecycle scripts; raw native terminal is disabled.
    commands = [[npm_path, "ci", "--ignore-scripts", "--no-audit", "--no-fund", "--fetch-retries=1", "--fetch-timeout=30000"],
        [selected, str(source / "node_modules/typescript/bin/tsc"), "--noEmit"],
        [selected, str(source / "node_modules/vite/bin/vite.js"), "build", "--config",
         str(source / "apps/desktop/vite.config.ts"), "--outDir", str(source / "apps/server/web"), "--emptyOutDir"]]
    for index, command in enumerate(commands):
        stage = ("依赖安装", "适配代码类型检查", "浏览器界面构建")[index]
        try:
            result = subprocess.run(command, cwd=source, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=900)
        except (OSError, subprocess.TimeoutExpired):
            raise DeskError(stage + "未完成；已有配置保留，请核对网络或运行时后重试。") from None
        if result.returncode:
            raise DeskError(stage + "未完成；已有配置保留，可在网络恢复后重试。未执行 npm 生命周期脚本。")
    if not (source / "apps/server/web/index.html").is_file():
        raise DeskError("浏览器界面构建产物缺失。")
    return subprocess.check_output([selected, "--version"], env=env, text=True).strip()


def _built_source_hashes(source, original):
    """Verify immutable inputs and bind the newly generated browser files."""
    source = path(source)
    hashes = {name: digest for name, digest in original.items() if not name.startswith("apps/server/web/")}
    for relative, digest in hashes.items():
        file = path(source / relative)
        if not file.is_relative_to(source) or not file.is_file() or hashlib.sha256(file.read_bytes()).hexdigest() != digest:
            raise DeskError("构建改变了固定源码，未登记为可启动界面。")
    web = path(source / "apps/server/web")
    files = list(web.rglob("*"))
    if len(files) > 500 or not (web / "index.html").is_file():
        raise DeskError("浏览器界面构建产物不完整。")
    for file in files:
        file = path(file)
        if file.is_file():
            info = file.stat()
            if (info.st_uid != os.geteuid() or info.st_nlink != 1 or info.st_mode & 0o022
                    or info.st_size > MAX_EXPANDED):
                raise DeskError("浏览器界面构建产物不符合私有安装要求。")
            hashes[str(file.relative_to(source))] = hashlib.sha256(file.read_bytes()).hexdigest()
    return hashes


def build(state_dir, *, node="node", npm="npm", installation_dir=None):
    state, record = _read(state_dir)
    with lock(state):
        _managed_start_guard(state, installation_dir)
        state, record = _read(state)
        _verify(state, record)
        _assert_isolation(state, record)
        record["build_complete"] = False
        record["source_hashes"] = {name: digest for name, digest in record["source_hashes"].items()
                                   if not name.startswith("apps/server/web/")}
        write_json(state / "instance.json", record)
        record["node_version"] = _build_source(state / "source", state / "home", node=node, npm=npm)
        record["source_hashes"] = _built_source_hashes(state / "source", record["source_hashes"])
        record["build_complete"] = True
        write_json(state / "instance.json", record)
    return status(state)


def start(state_dir, *, node="node", installation_dir=None):
    state, record = _read(state_dir)
    with lock(state):
        _managed_start_guard(state, installation_dir)
        state, record = _read(state)
        _verify(state, record)
        _assert_isolation(state, record)
        selected = _runtime(node)
        if not record["build_complete"] or not (state / "source/apps/server/web/index.html").is_file():
            raise DeskError("请先完成 Red Magic 工作区构建。")
        from provisioning import tenant_boundary
        _, boundary_policy = tenant_boundary._read(state)
        vm_mode = boundary_policy is not None and boundary_policy.get("mode") == "firecracker-vsock-v1"
        claude = str(state / "tenant-boundary/executor") if vm_mode else shutil.which(record["claude_path"])
        if not claude:
            raise DeskError("开发引擎未找到，请安装已验证的官方 Claude Code CLI，或在准备时指定其路径。")
        audit = json_object(read_private(state / "secrets/audit.json"))
        connection = _connection(audit)
        if connection["customer_id"] != record["customer_id"] or connection["binding_id"] != record["binding_id"]:
            raise DeskError("记录服务与工作区的固定身份不一致。")
        transcript = _transcript_configuration(state)
        if any(audit.get(key) != value for key, value in transcript.items()):
            write_json(state / "secrets/audit.json", {**audit, **transcript})
        # Fresh allowlisted environment, never inherited subscription OAuth or third-party routing settings.
        env = {key: value for key, value in os.environ.items() if key in {"PATH", "LANG", "LC_ALL", "TMPDIR"}}
        env["PATH"] = str(Path(selected).parent) + os.pathsep + env.get("PATH", "")
        env.update({"HOME": str(state / "home"), "CLAUDE_CONFIG_DIR": str(state / "claude-config"),
            "PROXY_HOST": "127.0.0.1", "PROXY_PORT": str(record["port"]), "PROXY_DATA_DIR": str(state / "data"),
            "PROXY_ADAPTER": "claude-code", "PROXY_TLS_MODE": "reverse-proxy" if record["public_host"] else "direct",
            "PROXY_TOKEN": read_private(state / "secrets/workspace.key").decode().strip(),
            "PROXY_RELEASE_REPO": "none", "CLAUDE_PATH": claude, "CLAUDE_CONTEXT_RETENTION_DAYS": "14",
            "ANTHROPIC_API_KEY": read_private(state / "secrets/anthropic.key").decode().strip(),
            "RED_MAGIC_AUDIT_CONFIG": str(state / "secrets/audit.json"), "DISABLE_AUTOUPDATER": "1"})
        if record["public_host"]:
            env["PROXY_ORIGINS"] = "https://" + record["public_host"]
        from provisioning import tenant_boundary
        with tenant_boundary.execution_environment(state, claude, env) as execution_env:
            return subprocess.run([selected, str(state / "source/apps/server/src/main.ts")], cwd=state / "source", env=execution_env).returncode


def refresh_credentials(state_dir, *, connection_file, api_key_file=None):
    """Rotate credentials without moving the immutable customer/environment binding."""
    state, record = _read(state_dir)
    connection = _connection(json_object(read_private(connection_file)))
    if connection["customer_id"] != record["customer_id"] or connection["binding_id"] != record["binding_id"]:
        raise DeskError("不能将现有工作区改绑其他客户或环境。")
    api = None
    if api_key_file is not None:
        api = read_private(api_key_file, maximum=16384).decode("ascii").strip()
        if not api.startswith("sk-ant-") or len(api) < 24 or any(ord(c) < 33 or ord(c) > 126 for c in api):
            raise DeskError("需要获授权的 Anthropic API Key，不接受订阅登录令牌。")
    with lock(state):
        _verify(state, record)
        _assert_isolation(state, record)
        from provisioning import desk_isolation
        try:
            desk_isolation.assert_available(connection["customer_id"], audit_url=connection["audit_url"])
        except desk_isolation.IsolationError as exc:
            raise DeskError(str(exc)) from None
        previous_connection = _connection(json_object(read_private(state / "secrets/audit.json")))
        if previous_connection["audit_url"] != connection["audit_url"] and any(
                directory.exists() and any(directory.iterdir())
                for directory in (path(state / "outbox"), path(state / "transcript-outbox"))):
            raise DeskError("还有待确认或未封口的本地记录，不能切换记录服务器地址；请先恢复原服务器回传。")
        transcript = _transcript_configuration(state)
        if api is not None:
            write_private(state / "secrets/anthropic.key", api + "\n")
        write_json(state / "secrets/audit.json", {"schema": 1, **connection,
            "outbox": str(state / "outbox"), "public_host": record["public_host"], **transcript})
        client = json_object(read_private(state / "Red-Magic.desk.json"))
        client["audit_portal_url"] = connection["audit_url"]
        write_json(state / "Red-Magic.desk.json", client)
    return status(state)
