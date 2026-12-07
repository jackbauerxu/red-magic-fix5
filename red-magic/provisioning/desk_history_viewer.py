"""Private, inert HTML views of validated managed-workspace history exports.

This is deliberately not the workspace client. It never loads scripts, opens a
socket, resumes a conversation, executes a tool, or applies a stored setting.
"""
from __future__ import annotations

import html
import json
import os
from pathlib import Path
import urllib.parse

from provisioning.common import SetupError, private_dir


PAGE_BYTES = 2 * 1024 * 1024
MAX_PAGES = 4096
MAX_VIEW_BYTES = 904 * 1024 * 1024
TEXT_CHUNK = 128 * 1024
CSP = ("default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; "
       "connect-src 'none'; img-src 'none'; object-src 'none'; base-uri 'none'; "
       "form-action 'none'; frame-src 'none'; media-src 'none'; font-src 'none'")
STYLE = ("body{font:16px/1.6 system-ui,sans-serif;max-width:1000px;margin:2rem auto;padding:0 1rem;"
         "color:#202020;background:#fafafa}a{color:#9c1744}pre{white-space:pre-wrap;overflow-wrap:anywhere;"
         "background:#fff;border:1px solid #ddd;padding:1rem}small{color:#555}li{margin:.4rem 0}")


def _head(title):
    return ("<!doctype html><html lang=zh-CN><meta charset=utf-8><meta name=viewport "
            "content=\"width=device-width,initial-scale=1\"><meta http-equiv=Content-Security-Policy "
            "content=\"" + html.escape(CSP, quote=True) + "\"><title>Red Magic · " + html.escape(title)
            + "</title><style>" + STYLE + "</style><body><h1>Red Magic · " + html.escape(title) + "</h1>"
            "<p><strong>只读历史存档</strong>：这里展示过去的文字记录，不会继续旧任务、执行工具或恢复登录授权。"
            "记录中的运行状态是历史证据，不表示任务仍在运行。文件只保存在本机私有目录。</p>")


class _Writer:
    def __init__(self, root):
        self.root = root
        self.total = 0
        self.pages = 0

    def write(self, relative, document):
        raw = document.encode("utf-8")
        self.total += len(raw)
        if self.total > MAX_VIEW_BYTES:
            raise SetupError("历史网页超出受控大小限制，未发布恢复目录。")
        target = self.root / relative
        private_dir(target.parent)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as output:
            output.write(raw)
            output.flush()
            os.fsync(output.fileno())


class _Pages:
    def __init__(self, writer, prefix, title):
        self.writer, self.prefix, self.title = writer, prefix, title
        self.parts, self.size, self.links = [], 0, []

    def add(self, text):
        # Escape after splitting. A single large tool result must not create an
        # unbounded HTML page; every character remains available over pages.
        for start in range(0, max(len(text), 1), TEXT_CHUNK):
            part = "<pre>" + html.escape(text[start:start + TEXT_CHUNK], quote=True) + "</pre>"
            size = len(part.encode("utf-8"))
            if self.parts and self.size + size > PAGE_BYTES:
                self.flush()
            self.parts.append(part)
            self.size += size

    def flush(self):
        if not self.parts:
            return
        self.writer.pages += 1
        if self.writer.pages > MAX_PAGES:
            raise SetupError("历史网页页数超出限制，未发布恢复目录。")
        name = "pages/" + self.prefix + "-" + str(len(self.links) + 1) + ".html"
        document = (_head(self.title) + '<p><a href="../index.html">返回历史目录</a></p>'
                    + "".join(self.parts) + "</body></html>\n")
        self.writer.write(name, document)
        self.links.append(name)
        self.parts, self.size = [], 0

    def finish(self):
        if not self.parts and not self.links:
            self.add("此会话没有事件记录。")
        self.flush()
        return self.links


def _rows(filename):
    with open(filename, "r", encoding="utf-8") as source:
        for line in source:
            yield json.loads(line)


def create_viewer(root, manifest):
    """Build only from the already validated, exclusively created staging tree."""
    root = Path(root)
    writer = _Writer(root)
    sessions = list(_rows(root / "history/sessions.jsonl"))
    records = iter(_rows(root / "history/events.jsonl"))
    event = next(records, None)
    index = [_head("工作区会话历史"), "<p>客户：" + html.escape(manifest["customer_id"])
             + "；来源环境：" + html.escape(manifest["binding_id"]) + "。</p>",
             "<p>此存档不导出项目代码、受控 API／采集凭据文件、浏览器登录授权表、SSH 私钥文件、待上传消息或运行环境。"
             "对话文字可能含有当时输入的敏感内容，请按原客户数据保护此目录。</p>",
             '<p>完整数据：<a href="history/sessions.jsonl" download>会话摘要</a> · '
             '<a href="history/events.jsonl" download>全部事件</a> · '
             '<a href="history/usage.jsonl" download>用量记录</a></p><h2>会话</h2><ul>']
    for number, session in enumerate(sessions, 1):
        pages = _Pages(writer, "session-" + str(number), session["title"])
        pages.add(json.dumps(session, ensure_ascii=False, indent=2))
        while event is not None and event["session_id"] == session["session_id"]:
            # Pretty indentation can expand a small deeply nested record by
            # hundreds of times before pagination. Canonical compact JSON
            # keeps the already bounded row bounded in memory as well.
            pages.add(json.dumps(event, ensure_ascii=False, separators=(",", ":"), allow_nan=False))
            event = next(records, None)
        links = pages.finish()
        index.append("<li>" + html.escape(session["title"]) + " — "
                     + " · ".join('<a href="' + link + '">第 ' + str(n) + " 页</a>"
                                  for n, link in enumerate(links, 1)) + "</li>")
    if not sessions:
        index.append("<li>没有工作区会话记录。</li>")
    index.append("</ul><h2>原生历史文件</h2><p>仅为原生 JSONL 的文字存档；未导入开发引擎，不能据此保证续聊。</p><ul>")
    natives = [entry for entry in manifest["entries"] if entry["path"].startswith("native/")]
    for number, entry in enumerate(natives, 1):
        name = entry["path"]
        pages = _Pages(writer, "native-" + str(number), "原生历史 " + str(number))
        # Native members have already passed bounded UTF-8 JSONL validation;
        # show them only as escaped text, never as workspace instructions.
        with open(root / name, "r", encoding="utf-8") as source:
            while chunk := source.read(TEXT_CHUNK):
                pages.add(chunk)
        links = pages.finish()
        href = html.escape(urllib.parse.quote(name, safe="/"), quote=True)
        index.append("<li>" + html.escape(name) + ' — <a href="' + href + '" download>原始文件</a> · '
                     + " · ".join('<a href="' + link + '">第 ' + str(n) + " 页</a>"
                                  for n, link in enumerate(links, 1)) + "</li>")
    if not natives:
        index.append("<li>没有纳入原生历史文件。</li>")
    index.append("</ul></body></html>\n")
    document = "".join(index)
    if len(document.encode("utf-8")) > PAGE_BYTES:
        raise SetupError("历史索引超过大小限制，未发布恢复目录。")
    writer.write("index.html", document)
    return {"html_pages": writer.pages + 1, "html_bytes": writer.total}
