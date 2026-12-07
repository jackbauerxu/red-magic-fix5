'use strict';
const form = document.getElementById('connect-form');
const input = document.getElementById('workspace-url');
const button = document.getElementById('connect-button');
const status = document.getElementById('status');
let pending = false;
window.redMagic.policy().then(value => {
  document.getElementById('development').hidden = !value.allowLoopback;
  document.getElementById('version').textContent = 'Red Magic ' + value.version;
}).catch(() => { status.textContent = '客户端初始化未完成，请关闭后重新打开。'; button.disabled = true; });
form.addEventListener('submit', async event => {
  event.preventDefault();
  if (pending) return;
  pending = true; button.disabled = true; status.textContent = '正在打开工作区…';
  try {
    const result = await window.redMagic.connect(input.value);
    status.textContent = result.ok ? '已打开工作区。关闭后再次连接需要重新登录。' : result.message;
  } catch { status.textContent = '连接没有完成，请核对地址后重试。'; }
  finally { pending = false; button.disabled = false; }
});

const byId = id => document.getElementById(id);
const tabNames = ['personal', 'workspace', 'routing'];
function selectTab(name, focus = false) {
  for (const item of tabNames) {
    const selected = item === name;
    byId(item + '-panel').hidden = !selected;
    byId(item + '-tab').setAttribute('aria-selected', String(selected));
    byId(item + '-tab').tabIndex = selected ? 0 : -1;
  }
  if (focus) byId(name + '-tab').focus();
}
for (const [index, name] of tabNames.entries()) {
  byId(name + '-tab').addEventListener('click', () => selectTab(name));
  byId(name + '-tab').addEventListener('keydown', event => {
    let next;
    if (event.key === 'ArrowRight') next = (index + 1) % tabNames.length;
    if (event.key === 'ArrowLeft') next = (index + tabNames.length - 1) % tabNames.length;
    if (event.key === 'Home') next = 0;
    if (event.key === 'End') next = tabNames.length - 1;
    if (next !== undefined) { event.preventDefault(); selectTab(tabNames[next], true); }
  });
}

// This renderer can only call the fixed personal APIs in the local preload.
// All user/model/tool output is rendered as plain text, never markup or links.
let personal = null, personalPollTimer, personalPolling = false;
let personalSequence = 0, personalAppliedSequence = 0;
let personalNotice = '', personalActionError = '', personalPollError = '';
let personalHistorySignature = '', personalDiagnosticAt = '';
const personalPending = new Set(), personalMessageNodes = new Map();
const personalPhases = {
  idle: '准备就绪', preparing: '正在准备组件', login: '正在登录',
  running: '正在处理任务', waiting_permission: '等待权限确认',
  canceling: '正在停止', error: '需要处理',
};
const personalActivePhases = new Set(['preparing', 'login', 'running', 'waiting_permission', 'canceling']);
const personalRoles = { user: '你', assistant: 'Claude', system: '会话状态', tool: '工具结果' };
const asText = value => typeof value === 'string' ? value : '';
function personalBusy() {
  return Boolean(personal?.busy || personalActivePhases.has(personal?.phase));
}
function personalReady() {
  return Boolean(personal?.runtime?.ready && personal?.auth?.loggedIn && personal?.project?.path);
}
function personalHasDiagnostics() {
  return Boolean(personal?.diagnostic || personal?.preparation?.operation === 'prepare');
}
function preparationDuration(value) {
  if (!Number.isSafeInteger(value) || value < 0) return '未记录';
  if (value < 1000) return value + ' 毫秒';
  if (value < 60000) return (value / 1000).toFixed(1) + ' 秒';
  return Math.floor(value / 60000) + ' 分 ' + ((value % 60000) / 1000).toFixed(1) + ' 秒';
}
function personalButtons() {
  const loaded = Boolean(personal), busy = personalBusy(), pending = personalPending.size > 0;
  const locked = busy || pending;
  byId('personal-prepare').disabled = !loaded || locked;
  byId('personal-prepare').textContent = personal?.runtime?.ready ? '检查并更新组件' : '准备官方组件';
  byId('personal-refresh').disabled = !loaded || locked;
  byId('personal-login').disabled = !personal?.runtime?.ready || locked;
  byId('personal-login').textContent = personal?.auth?.loggedIn ? '重新登录本人账户' : '登录本人账户';
  byId('personal-login-method').disabled = !personal?.runtime?.ready || locked;
  byId('personal-open-login').hidden = !personal?.auth?.canOpenLogin;
  byId('personal-open-login').disabled = personalPending.has('openLogin');
  const diagnosticsPending = personalPending.has('copyDiagnostics') || personalPending.has('exportDiagnostics');
  byId('personal-copy-diagnostics').disabled = !personalHasDiagnostics() || diagnosticsPending;
  byId('personal-export-diagnostics').disabled = !personalHasDiagnostics() || diagnosticsPending;
  byId('personal-project').disabled = !loaded || locked;
  byId('personal-project').textContent = personal?.project ? '更换项目文件夹' : '选择项目文件夹';
  byId('personal-new').disabled = !loaded || locked;
  byId('personal-session').disabled = !loaded || locked || !personal?.sessions?.length;
  byId('personal-resume').disabled = !loaded || locked || !byId('personal-session').value;
  byId('personal-prompt').disabled = !personalReady();
  byId('personal-send').disabled = !personalReady() || locked || !byId('personal-prompt').value.trim();
  byId('personal-cancel').hidden = !busy;
  byId('personal-cancel').disabled = personal?.phase === 'canceling' || personalPending.has('cancel');
  for (const id of ['personal-allow', 'personal-deny']) {
    byId(id).disabled = !personal?.approval || personalPending.has('approve') || personalPending.has('cancel') || personal?.phase === 'canceling';
  }
}
function showPersonalStatus() {
  const busy = personalBusy();
  byId('personal-status').textContent = busy ? asText(personal?.statusText) || personalPhases[personal?.phase] :
    personalNotice || asText(personal?.statusText) || '完成准备后即可发送任务。';
  const error = personalActionError || personalPollError || asText(personal?.error);
  byId('personal-error').hidden = !error;
  byId('personal-error').textContent = error;
  const diagnostic = personal?.diagnostic, preparation = personal?.preparation;
  byId('personal-diagnostics').hidden = !personalHasDiagnostics();
  const recordKey = asText(diagnostic?.at) + '|' + asText(preparation?.startedAt);
  if (personalDiagnosticAt !== recordKey) {
    personalDiagnosticAt = recordKey;
    byId('personal-diagnostics-copy-status').textContent = '';
  }
  const lines = [];
  if (diagnostic) {
    if (!busy && !personalNotice && personal?.phase === 'error') {
      byId('personal-status').textContent = '当前停在「' + (asText(diagnostic.stageLabel) || '组件检查') + '」，请查看下面的原因。';
    }
    lines.push(
      '失败步骤：' + (asText(diagnostic.stageLabel) || asText(diagnostic.stage)),
      '错误代码：' + asText(diagnostic.code) + (diagnostic.systemCode ? ' / ' + asText(diagnostic.systemCode) : ''),
      '组件缓存：' + (diagnostic.cachedCandidateAvailable ? '已保留；再次准备时先重新核验，再继续检查。' : '尚无可复用的已验证组件。'),
      '记录时间：' + asText(diagnostic.at),
    );
  }
  if (preparation?.operation === 'prepare') {
    const labels = { running: '进行中', completed: '完成', failed: '失败', canceled: '已取消' };
    if (lines.length) lines.push('');
    lines.push('本次准备：' + (labels[preparation.status] || '未记录') + ' · 总耗时 ' + preparationDuration(preparation.durationMs));
    for (const step of Array.isArray(preparation.stages) ? preparation.stages.slice(-64) : []) {
      lines.push((asText(step.stageLabel) || asText(step.stage)) + '：' + preparationDuration(step.durationMs) + ' · ' + (labels[step.status] || '未记录'));
    }
    if (preparation.truncated) lines.push('仅显示最近 64 个阶段，总耗时仍包括全部阶段。');
  }
  byId('personal-diagnostics-text').textContent = lines.join('\n');
}
function showPersonalMessages(rows) {
  const transcript = byId('personal-transcript'), container = byId('personal-messages');
  const following = transcript.scrollHeight - transcript.scrollTop - transcript.clientHeight < 70;
  const retained = new Set();
  let changed = false;
  for (const [index, row] of rows.entries()) {
    const id = asText(row.id) || 'message-' + index;
    const role = Object.hasOwn(personalRoles, row.role) ? row.role : 'system';
    let item = personalMessageNodes.get(id);
    if (!item) {
      const article = document.createElement('article'), label = document.createElement('span'), content = document.createElement('pre');
      article.className = 'personal-message'; label.className = 'personal-message-label'; content.className = 'personal-message-text';
      article.append(label, content); item = { article, label, content }; personalMessageNodes.set(id, item); changed = true;
    }
    item.article.dataset.role = role;
    item.label.textContent = personalRoles[role];
    if (item.content.textContent !== asText(row.text)) { item.content.textContent = asText(row.text); changed = true; }
    if (container.children[index] !== item.article) { container.insertBefore(item.article, container.children[index] || null); changed = true; }
    retained.add(id);
  }
  for (const [id, item] of personalMessageNodes) {
    if (!retained.has(id)) { item.article.remove(); personalMessageNodes.delete(id); changed = true; }
  }
  byId('personal-empty').hidden = rows.length > 0;
  if (changed && following) transcript.scrollTop = transcript.scrollHeight;
}
function showPersonalHistory(rows) {
  const signature = JSON.stringify(rows.map(row => [row.id, row.title, row.project, row.updatedAt]));
  byId('personal-history-count').textContent = String(rows.length);
  if (signature === personalHistorySignature) return;
  const select = byId('personal-session'), previous = select.value;
  const options = rows.map(row => {
    const option = document.createElement('option'); option.value = asText(row.id);
    const updated = new Date(row.updatedAt);
    const date = Number.isNaN(updated.getTime()) ? '' : updated.toLocaleDateString();
    option.textContent = (asText(row.title) || '未命名会话') + (date ? ' · ' + date : '');
    return option;
  });
  const empty = document.createElement('option'); empty.value = ''; empty.textContent = rows.length ? '选择要恢复的会话' : '暂无历史会话';
  select.replaceChildren(empty, ...options);
  if (rows.some(row => row.id === previous)) select.value = previous;
  personalHistorySignature = signature;
}
function showPersonal(value, sequence) {
  if (!value || typeof value !== 'object' || !value.runtime || !value.auth || !Array.isArray(value.messages)) throw new Error('invalid-state');
  if (sequence < personalAppliedSequence) return;
  const previouslyBusy = personalBusy(), previousApproval = personal?.approval?.requestId;
  personalAppliedSequence = sequence; personal = value;
  // A completed asynchronous operation must show its final runtime result.
  if ((previouslyBusy && !personalBusy()) || value.phase === 'error') personalNotice = '';
  const runtime = value.runtime, auth = value.auth, project = value.project;
  const stage = byId('personal-stage'); stage.dataset.phase = asText(value.phase);
  stage.textContent = personalBusy() ? personalPhases[value.phase] || '正在处理' : value.phase === 'error' ? '需要处理' : personalReady() ? '可以开始对话' : '完成三步准备';
  byId('personal-runtime-mark').textContent = runtime.ready ? '已就绪' : value.phase === 'preparing' ? '处理中' : runtime.candidateCached ? '已缓存' : '待准备';
  byId('personal-runtime-mark').closest('.setup-step').dataset.ready = String(Boolean(runtime.ready));
  const progress = Number.isFinite(runtime.progress?.received) && Number.isFinite(runtime.progress?.total) && runtime.progress.total > 0 ?
    Math.floor(runtime.progress.received / 1024 / 1024) + ' / ' + Math.ceil(runtime.progress.total / 1024 / 1024) + ' MiB' : asText(runtime.progress);
  byId('personal-runtime-status').textContent = value.phase === 'preparing' && asText(runtime.preparationStageLabel) ?
    asText(runtime.preparationStageLabel) + (progress ? ' · ' + progress : '') : runtime.ready ?
    'Claude Code ' + (asText(runtime.version) || '已准备') + (runtime.verified ? ' · 已校验' : '') +
    (runtime.updateAvailable ? ' · 有新版本可更新' : '') : runtime.candidateCached ?
    '已保留下载文件；再次准备会重新核验并继续检查。' : progress || '首次使用请准备官方 Claude Code 组件。';
  byId('personal-network-status').textContent = asText(value.network?.statusText);
  byId('personal-network-status').hidden = !asText(value.network?.statusText);
  byId('personal-auth-mark').textContent = auth.loggedIn ? '已登录' : auth.loginRunning ? '登录中' : '待登录';
  byId('personal-auth-mark').closest('.setup-step').dataset.ready = String(Boolean(auth.loggedIn));
  byId('personal-auth-status').textContent = auth.loggedIn ? '本人官方账户已登录，可用于当前个人任务。' :
    auth.loginRunning ? '请在官方登录页完成本人账户登录，完成后这里会自动更新。' : '选择账户类型后，由官方组件打开登录流程。';
  byId('personal-project-mark').textContent = project?.path ? '已选择' : '待选择';
  byId('personal-project-mark').closest('.setup-step').dataset.ready = String(Boolean(project?.path));
  byId('personal-project-status').textContent = asText(project?.path) || '选择要处理的文件夹。';
  byId('personal-chat-project').textContent = project?.path ? asText(project.name) || asText(project.path) : '尚未选择项目';
  showPersonalMessages(value.messages);
  showPersonalHistory(Array.isArray(value.sessions) ? value.sessions : []);
  byId('personal-approval').hidden = !value.approval;
  byId('personal-approval-description').textContent = asText(value.approval?.description) || 'Claude 正在等待你确认此工具操作。';
  byId('personal-approval-tool').textContent = asText(value.approval?.toolName);
  byId('personal-approval-input').textContent = asText(value.approval?.inputText);
  personalButtons(); showPersonalStatus();
  if (value.approval?.requestId && value.approval.requestId !== previousApproval && !byId('personal-panel').hidden) {
    byId('personal-approval-heading').focus({ preventScroll: true });
    byId('personal-approval').scrollIntoView({ block: 'nearest', behavior: 'auto' });
  }
}
async function pollPersonal() {
  clearTimeout(personalPollTimer);
  if (personalPolling) return;
  personalPolling = true;
  const sequence = ++personalSequence;
  try {
    const result = await window.redMagic.personalState();
    if (!result.ok || !result.state) throw new Error('state-unavailable');
    personalPollError = ''; showPersonal(result.state, sequence);
  } catch {
    personalPollError = '个人模式状态暂时无法读取。将自动重试；如一直未恢复，请关闭后重新打开 Red Magic。';
    showPersonalStatus();
  } finally {
    personalPolling = false;
    personalPollTimer = setTimeout(pollPersonal, personalBusy() ? 800 : 3000);
  }
}
async function personalAction(name, action, notice, onSuccess) {
  if (personalPending.has(name)) return;
  personalPending.add(name); personalActionError = ''; personalNotice = '';
  personalButtons(); showPersonalStatus();
  const sequence = ++personalSequence;
  try {
    const result = await action();
    if (result?.state) showPersonal(result.state, sequence);
    if (!result?.ok) personalActionError = asText(result?.message) || '操作没有完成，请检查状态后重试。';
    else if (result.canceled) personalNotice = asText(result.message) || '已取消选择，原会话和项目保持不变。';
    else { personalNotice = asText(result.message) || notice || ''; if (onSuccess) onSuccess(); }
  } catch { personalActionError = '操作结果暂时无法确认。请先重新检查状态，再重试。'; }
  finally { personalPending.delete(name); personalButtons(); showPersonalStatus(); void pollPersonal(); }
}
byId('personal-prepare').addEventListener('click', () => personalAction('prepare', () => window.redMagic.personalPrepare(), '正在准备官方组件…'));
byId('personal-copy-diagnostics').addEventListener('click', () => personalAction('copyDiagnostics', () => window.redMagic.personalCopyDiagnostics(), '诊断信息已复制。', () => {
  byId('personal-diagnostics-copy-status').textContent = '诊断信息已复制。';
}));
byId('personal-export-diagnostics').addEventListener('click', () => personalAction('exportDiagnostics', () => window.redMagic.personalExportDiagnostics(), '诊断 JSON 已保存。', () => {
  byId('personal-diagnostics-copy-status').textContent = '诊断 JSON 已保存，可交给管理员或开发人员。';
}));
byId('personal-refresh').addEventListener('click', () => personalAction('refresh', () => window.redMagic.personalRefresh(), '已重新检查组件和本人登录状态。'));
byId('personal-login').addEventListener('click', () => personalAction('login', () => window.redMagic.personalLogin({ method: byId('personal-login-method').value }), '请完成本人官方账户登录。'));
byId('personal-open-login').addEventListener('click', () => personalAction('openLogin', () => window.redMagic.personalOpenLogin(), '已请求打开官方登录页，请在浏览器中继续。'));
byId('personal-project').addEventListener('click', () => personalAction('project', () => window.redMagic.personalChooseProject(), '已选择项目，可以继续个人任务。'));
byId('personal-new').addEventListener('click', () => personalAction('newSession', () => window.redMagic.personalNewSession(), '已开始新会话。原会话可在历史会话中恢复。'));
byId('personal-session').addEventListener('change', personalButtons);
byId('personal-resume').addEventListener('click', () => personalAction('resume', () => window.redMagic.personalResume({ sessionId: byId('personal-session').value }), '已恢复历史会话。'));
byId('personal-cancel').addEventListener('click', () => personalAction('cancel', () => window.redMagic.personalCancel(), '已请求停止当前操作。'));
for (const [id, allow] of [['personal-allow', true], ['personal-deny', false]]) {
  byId(id).addEventListener('click', () => {
    const requestId = personal?.approval?.requestId;
    if (!requestId) return;
    void personalAction('approve', () => window.redMagic.personalApprove({ requestId, allow }), allow ? '已允许当前工具请求。' : '已拒绝当前工具请求。');
  });
}
byId('personal-prompt').addEventListener('input', personalButtons);
byId('personal-prompt').addEventListener('keydown', event => {
  if ((event.ctrlKey || event.metaKey) && event.key === 'Enter' && !event.isComposing) {
    event.preventDefault();
    if (!byId('personal-send').disabled) byId('personal-form').requestSubmit();
  }
});
byId('personal-form').addEventListener('submit', event => {
  event.preventDefault();
  if (byId('personal-send').disabled) return;
  const text = byId('personal-prompt').value;
  void personalAction('send', () => window.redMagic.personalSend({ text }), '', () => {
    if (byId('personal-prompt').value === text) byId('personal-prompt').value = '';
  });
});
window.addEventListener('beforeunload', () => clearTimeout(personalPollTimer));
void pollPersonal();

let routingState, routingBusy = false, routingDirty = false;
let proxyDetails = null, proxyBusy = false;
const routingStatus = byId('routing-status');
function routingButtons() {
  for (const id of ['routing-generate', 'routing-import', 'routing-reset']) byId(id).disabled = !routingState || routingBusy || proxyBusy;
  byId('routing-undo').disabled = !routingState?.canUndo || routingBusy || proxyBusy;
  for (const id of ['routing-copy', 'routing-export']) byId(id).disabled = !routingState?.generated || routingDirty || routingBusy || proxyBusy;
  for (const id of ['routing-policy', 'routing-shared', 'routing-format']) byId(id).disabled = !routingState || routingBusy || proxyBusy;
  proxyButtons();
}
function previewText() {
  byId('routing-output').value = !routingDirty && routingState?.outputs ? routingState.outputs[byId('routing-format').value] : '';
}
function showRules(id, rows) {
  byId(id).replaceChildren(...rows.map(row => {
    const item = document.createElement('li'), code = document.createElement('code');
    code.textContent = row.type + ', ' + row.value + (row.no_resolve ? ', no-resolve' : '');
    item.append(code); return item;
  }));
}
function showRouting(value) {
  routingState = value; routingDirty = false;
  byId('routing-policy').value = value.policy;
  byId('routing-shared').checked = value.includeShared;
  byId('routing-shared-count').textContent = value.shared.length + ' 条';
  byId('routing-count').textContent = '本次选中 ' + value.selectedCount + ' 条 · 主规则 ' + value.main.length + ' · 共享 ' + (value.includeShared ? value.shared.length : 0);
  byId('routing-list-count').textContent = '（' + (value.main.length + value.shared.length) + ' 条）';
  byId('routing-main-title').textContent = '主规则 · ' + value.main.length;
  byId('routing-shared-title').textContent = '共享规则 · ' + value.shared.length + (value.includeShared ? '（已包括）' : '（未选中）');
  showRules('routing-main-list', value.main); showRules('routing-shared-list', value.shared);
  byId('routing-stage').textContent = value.generated ? '已生成配置 · 未验证生效' : '已载入规则库';
  byId('routing-mode').textContent = (value.mode === 'builtin' ? '当前使用内置规则库。' : '当前使用用户导入片段；不代表内置来源背书。') +
    (value.persisted ? ' 已保存到本用户私有目录，重启后保留，可撤回上次更改。' : ' 本次运行未启用持久保存。');
  byId('routing-provenance').textContent = '内置库 ' + value.preset.id + ' · 修订 ' + value.preset.revision + '；依据用户提供的两张更正图转录。';
  const sources = [value.preset.sources.original_post, value.preset.sources.correction_post,
    '规则库 SHA256：' + value.preset.sha256, ...value.preset.sources.images.map(image => image.filename + ' · SHA256 ' + image.sha256)];
  byId('routing-sources').replaceChildren(...sources.map(text => { const row = document.createElement('p'); row.textContent = text; return row; }));
  previewText(); routingButtons();
  window.redMagic.proxyState().then(result => { if (result.ok) showProxy(result.proxy); }).catch(() => {});
}
function changedDraft() {
  if (!routingState) return;
  routingDirty = byId('routing-policy').value !== routingState.policy || byId('routing-shared').checked !== routingState.includeShared;
  byId('routing-stage').textContent = routingDirty ? '有更改 · 尚未生成' : routingState.generated ? '已生成配置 · 未验证生效' : '已载入规则库';
  const selected = routingState.main.length + (byId('routing-shared').checked ? routingState.shared.length : 0);
  byId('routing-count').textContent = '本次选中 ' + selected + ' 条 · 主规则 ' + routingState.main.length + ' · 共享 ' + (byId('routing-shared').checked ? routingState.shared.length : 0);
  previewText(); routingButtons();
}
byId('routing-policy').addEventListener('input', changedDraft);
byId('routing-shared').addEventListener('change', changedDraft);
byId('routing-format').addEventListener('change', previewText);
async function routingAction(action, message) {
  if (routingBusy || proxyBusy || !routingState) return;
  routingBusy = true; routingButtons(); routingStatus.textContent = '正在处理…';
  try {
    const result = await action();
    if (result.canceled) { routingStatus.textContent = '已取消，规则与预览保持原状。'; return; }
    if (!result.ok) {
      if (result.state && result.state.revision !== routingState.revision) showRouting(result.state);
      routingStatus.textContent = result.message; return;
    }
    if (result.state) showRouting(result.state);
    routingStatus.textContent = message;
  } catch { routingStatus.textContent = '操作未完成，原规则继续保留。请核对独立片段后重试。'; }
  finally { routingBusy = false; routingButtons(); }
}
byId('routing-generate').addEventListener('click', () => routingAction(() => window.redMagic.routingGenerate({
  revision: routingState.revision, policy: byId('routing-policy').value, includeShared: byId('routing-shared').checked,
}), '已生成同一出口的配置片段并保存。可在下方预览应用到本机 Mihomo，或导出到其他客户端。'));
byId('routing-import').addEventListener('click', () => routingAction(() => window.redMagic.routingImport(routingState.revision), '已载入完整校验通过的片段。请核对出口与清单，再生成预览。'));
byId('routing-reset').addEventListener('click', () => routingAction(() => window.redMagic.routingReset(routingState.revision), '已恢复内置 36 + 6 条规则，保留当前出口名称；可撤回。'));
byId('routing-undo').addEventListener('click', () => routingAction(() => window.redMagic.routingUndo(routingState.revision), '已撤回上次更改。没有改变系统或远端代理。'));
for (const action of ['copy', 'export']) {
  byId('routing-' + action).addEventListener('click', () => routingAction(() => window.redMagic[action === 'copy' ? 'routingCopy' : 'routingExport']({
    revision: routingState.revision, format: byId('routing-format').value,
  }), action === 'copy' ? '已复制生成片段。实际代理仍需在外部客户端应用并验证。' : '已保存新的独立片段，没有修改已有代理配置或启用系统代理。'));
}
window.redMagic.routingState().then(result => {
  if (!result.ok) throw new Error();
  showRouting(result.state);
}).catch(() => { routingStatus.textContent = '规则库无法核验，请重新打开客户端。'; routingButtons(); });

function proxyButtons() {
  const locked = proxyBusy || routingBusy;
  byId('proxy-preview').disabled = locked || !routingState?.generated || routingDirty || Boolean(proxyDetails?.transaction?.recoveryRequired);
  byId('proxy-apply').disabled = locked || !proxyDetails?.pendingPreview || routingDirty;
  byId('proxy-query').disabled = locked;
  byId('proxy-observe').disabled = locked || proxyDetails?.transaction?.status !== 'applied';
  byId('proxy-restore').disabled = locked || !proxyDetails?.transaction;
  for (const id of ['proxy-controller', 'proxy-secret']) byId(id).disabled = locked;
}
function showProxy(value) {
  proxyDetails = value;
  const preview = value.pendingPreview;
  byId('proxy-preview-text').textContent = preview ?
    `${preview.configFile} · ${preview.count} 条规则 → ${preview.policy} · 固定策略链：${preview.chain.join(' → ')}。核对后确认应用。` :
    '尚无待应用预览。选择活动配置时只检查，不修改文件或内核。';
  const transaction = value.transaction;
  const labels = { prepared: '写入前记录已建立', file_written: '已写文件，内核结果待确认', applied: '已应用', rolled_back: '已恢复原配置', recovery_required: '需要查询或恢复原事务' };
  byId('proxy-state').textContent = transaction ?
    `事务 ${transaction.id} · ${labels[transaction.status] || '待检查'} · ${transaction.configFile}。` +
    (transaction.runtimeRulesVerified ? '本次已核实内核规则和固定策略链。' : '当前仅显示保存的事务记录，请查询内核。') +
    ' 公网出口 IP 尚未验证。' : '尚未应用到本机代理。';
  if (value.observation) {
    const observation = value.observation;
    byId('proxy-state').textContent += ` 当前观察到 ${observation.matchedConnections} 条规则命中；` +
      (observation.matchingPolicyChain ? '命中连接经过同一固定策略链。' : '尚未取得一致的连接链证据。');
  }
  proxyButtons();
}
const proxyConnection = () => ({ controller: byId('proxy-controller').value, secret: byId('proxy-secret').value });
async function proxyAction(action, message) {
  if (proxyBusy || routingBusy) return;
  proxyBusy = true; routingButtons(); byId('proxy-status').textContent = '正在检查本机代理…';
  try {
    const result = await action();
    if (result.proxy) showProxy(result.proxy);
    byId('proxy-status').textContent = result.canceled ? '已取消，未执行该操作。' : result.ok ? message : result.message;
  } catch { byId('proxy-status').textContent = '操作结果未能确认。请查询原事务，避免重复应用。'; }
  finally { proxyBusy = false; routingButtons(); }
}
byId('proxy-preview').addEventListener('click', () => proxyAction(() => window.redMagic.proxyPreview({ ...proxyConnection(), revision: routingState.revision }), '活动配置与内核已核对。请查看预览，再确认应用。'));
byId('proxy-apply').addEventListener('click', () => proxyAction(() => window.redMagic.proxyApply({ id: proxyDetails.pendingPreview.id, revision: routingState.revision }), '已写入活动配置、重载并回读核对规则。请再观察实际连接命中。'));
byId('proxy-query').addEventListener('click', () => proxyAction(() => window.redMagic.proxyQuery(proxyConnection()), '已查询现有事务与内核；未重复执行应用请求。'));
byId('proxy-observe').addEventListener('click', () => proxyAction(() => window.redMagic.proxyObserve(proxyConnection()), '已读取当前活动连接的规则和策略链；未发起模型请求，也未读取其他连接内容。'));
byId('proxy-restore').addEventListener('click', () => proxyAction(() => window.redMagic.proxyRestore(proxyConnection()), '已核实恢复原配置。'));
for (const id of ['proxy-controller', 'proxy-secret']) byId(id).addEventListener('input', () => {
  if (proxyDetails) { proxyDetails.pendingPreview = null; proxyButtons(); }
});
window.redMagic.proxyState().then(result => {
  if (result.ok) { showProxy(result.proxy); if (result.proxy.transaction) byId('proxy-controller').value = result.proxy.transaction.controller; }
}).catch(() => { byId('proxy-status').textContent = '本机代理事务记录无法读取，未执行网络操作。'; });
