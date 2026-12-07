'use strict';
// TEST FIXTURE ONLY. This file never represents a model or a real signed CLI.
// The production main process has no IPC/env/command-line route to this fixture.
const fs = require('node:fs');
const path = require('node:path');
const readline = require('node:readline');
const { randomUUID } = require('node:crypto');
const args = process.argv.slice(2);
const config = process.env.CLAUDE_CONFIG_DIR;
const output = frame => process.stdout.write(JSON.stringify(frame) + '\n');
const authFile = path.join(config, 'fixture-auth.json');
if (args.includes('--version')) { process.stdout.write((process.env.REDMAGIC_FIXTURE_VERSION || '2.1.323') + ' (Claude Code)\n'); process.exit(0); }
if (args.includes('--help')) {
  process.stdout.write('--input-format --output-format --permission-prompt-tool --setting-sources --strict-mcp-config --session-id --disable-slash-commands\n');
  process.exit(0);
}
if (args.includes('auth') && args.includes('status')) {
  const loggedIn = fs.existsSync(authFile);
  output({ loggedIn, authMethod: loggedIn ? 'claude.ai' : 'none', subscriptionType: loggedIn ? 'pro' : null,
    configDirectory: process.env.REDMAGIC_FIXTURE_BAD_CONFIG === '1' ? '/wrong/config' : config });
  process.exit(loggedIn ? 0 : 1);
}
if (args.includes('auth') && args.includes('login')) {
  if (process.env.REDMAGIC_FIXTURE_IGNORE_TERM === '1') process.on('SIGTERM', () => {});
  process.stdout.write('https://claude.ai/oauth/authorize?response_type=code&client_id=redmagic-fixture&state=test-only\n');
  if (process.env.REDMAGIC_FIXTURE_LOGIN_HANG === '1') setInterval(() => {}, 1000);
  else setTimeout(() => { fs.writeFileSync(authFile, '{"fixture":true}\n', { mode: 0o600 }); process.exit(0); }, 250);
} else {
  const idArg = args.find(value => value.startsWith('--session-id=') || value.startsWith('--resume='));
  const id = idArg ? idArg.slice(idArg.indexOf('=') + 1) : randomUUID();
  let tool = null, canceled = false;
  function finish(value, error = false) {
    output({ type: 'result', subtype: error ? 'error_during_execution' : 'success', session_id: id, is_error: error,
      duration_ms: 1, duration_api_ms: 0, num_turns: 1, result: value });
  }
  function answer(value) {
    output({ type: 'stream_event', parent_tool_use_id: null, event: { type: 'content_block_delta', delta: { type: 'text_delta', text: value.slice(0, 3) } } });
    output({ type: 'stream_event', parent_tool_use_id: null, event: { type: 'content_block_delta', delta: { type: 'text_delta', text: value.slice(3) } } });
    output({ type: 'assistant', message: { content: [{ type: 'text', text: value }] }, parent_tool_use_id: null });
    finish(value);
  }
  const input = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  input.on('line', line => {
    const frame = JSON.parse(line);
    if (frame.type === 'control_request') {
      if (frame.request.subtype === 'initialize') {
        output({ type: 'control_response', response: { subtype: 'success', request_id: frame.request_id, response: { commands: [], models: [], account: {} } } });
      } else if (frame.request.subtype === 'interrupt') {
        canceled = true; tool = null;
        output({ type: 'control_response', response: { subtype: 'success', request_id: frame.request_id, response: {} } });
        finish('测试会话已取消。');
      }
    } else if (frame.type === 'user') {
      canceled = false;
      output({ type: 'system', subtype: 'init', session_id: id, permissionMode: 'default', claude_code_version: process.env.REDMAGIC_FIXTURE_VERSION || '2.1.323' });
      const prompt = frame.message.content;
      if (prompt === 'malformed') { process.stdout.write('not-json\n'); return; }
      if (prompt === 'wrong-session') { output({ type: 'result', session_id: randomUUID(), result: 'wrong' }); return; }
      if (prompt === 'wait') return;
      if (prompt === 'question') {
        tool = { requestId: randomUUID(), prompt, input: { questions: [{ question: 'Which file?', header: 'File', options: [{ label: 'A', description: 'A' }, { label: 'B', description: 'B' }], multiSelect: false }] } };
        output({ type: 'control_request', request_id: tool.requestId, request: { subtype: 'can_use_tool', tool_name: 'AskUserQuestion', input: tool.input } });
        return;
      }
      if (prompt === 'approve' || prompt === 'deny' || prompt === 'cancel-permission') {
        const requestId = randomUUID();
        tool = { requestId, prompt, input: { file_path: path.join(process.cwd(), 'approved-by-fixture.txt'), content: 'Approved fixture operation.\n' } };
        output({ type: 'control_request', request_id: requestId, request: { subtype: 'can_use_tool', tool_name: 'Write', input: tool.input, tool_use_id: 'fixture-tool', description: '仅用于测试：向选定项目写入一个测试文件。' } });
        if (prompt === 'cancel-permission') setTimeout(() => {
          if (!canceled && tool) { output({ type: 'control_cancel_request', request_id: tool.requestId }); tool = null; answer('请求已撤回。'); }
        }, 100);
      } else answer('测试组件回复：' + prompt);
    } else if (frame.type === 'control_response' && tool && frame.response.request_id === tool.requestId) {
      const decision = frame.response.response;
      const completedRequestId = tool.requestId;
      if (tool.prompt === 'question') {
        assertQuestionDenied(decision); tool = null; answer('请在聊天中回答：你希望修改哪个文件？'); return;
      }
      if (decision.behavior === 'allow') {
        if (JSON.stringify(decision.updatedInput) !== JSON.stringify(tool.input)) { finish('Permission input changed', true); return; }
        fs.writeFileSync(tool.input.file_path, tool.input.content, { mode: 0o600 }); answer('已执行本次允许的测试操作。');
      } else answer('已拒绝测试操作。');
      tool = null;
      setTimeout(() => output({ type: 'control_cancel_request', request_id: completedRequestId }), 25);
    }
  });
  input.on('close', () => process.exit(0));
}
function assertQuestionDenied(decision) {
  if (decision.behavior !== 'deny' || typeof decision.message !== 'string') throw new Error('Structured question must not be falsely approved without answers.');
}
