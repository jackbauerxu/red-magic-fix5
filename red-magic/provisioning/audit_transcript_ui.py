"""Authorized transcript and deterministic-review UI, without remote assets.

The enclosing audit page owns login, request/CSRF handling and polling. Every
record is untrusted content: all dynamic rendering uses textContent or text
nodes. No markdown, HTML, shell commands or tool payloads are executed here.
"""

STYLE = r'''
.transcript-grid{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:14px;margin:18px 0}.transcript-stat{border:1px solid var(--line);border-radius:10px;padding:14px}.transcript-stat p{margin:5px 0 0}.transcript-address{word-break:break-all;font:13px/1.6 ui-monospace,SFMono-Regular,monospace}.transcript-entry{border:1px solid var(--line);border-left:4px solid #81738b;border-radius:10px;padding:16px;margin:14px 0}.transcript-entry.user{border-left-color:var(--red)}.transcript-entry.assistant{border-left-color:#39765c}.transcript-entry.tool{border-left-color:#aa6c21}.transcript-entry pre{max-height:45vh}.transcript-review-rule{border:1px solid var(--line);border-radius:10px;padding:14px;margin:12px 0}.transcript-review-rule label{display:block;margin:8px 0}.transcript-review-rule input[type=text],.transcript-review-rule textarea,.transcript-filter input,#transcript-semantic-form input[type=text]{width:100%;max-width:100%;border:1px solid var(--line);border-radius:7px;padding:8px;font:inherit}.transcript-review-rule textarea{min-height:65px}.transcript-review-rule .row label{display:inline-flex;gap:5px;align-items:center}.transcript-filter{max-width:420px}.transcript-grid .muted{overflow-wrap:anywhere}#transcript-sessions table{min-width:740px}#transcript-review-version,#transcript-semantic-state,#transcript-semantic-message{overflow-wrap:anywhere}.transcript-scroll-hint{display:none}#transcript-dialog{width:min(980px,calc(100% - 32px))}#transcript-message,#transcript-review-message,#transcript-center-state{white-space:pre-wrap;overflow-wrap:anywhere}#transcript-runs .notice{margin:9px 0}details>summary{cursor:pointer}select{font:inherit;padding:7px;border:1px solid var(--line);border-radius:7px;background:white;color:var(--ink)}@media(max-width:700px){.transcript-scroll-hint{display:block}.transcript-grid{grid-template-columns:1fr}.transcript-entry{padding:12px}}
'''

PANEL = r'''
<section id="transcripts-card" class="card" hidden>
<div class="row space"><div><h2>双向会话与自动检查</h2><p class="muted">查看受管入口实际回传的客户输入、助手输出与可见工具结果。正文按页读取，不采集模型隐藏思考。</p></div><button id="transcript-refresh">刷新会话与状态</button></div>
<p id="transcript-center-address" class="transcript-address">正在读取实际中央服务地址…</p><p id="transcript-center-state" class="notice" role="status">中央服务状态尚未核验。</p>
<div class="transcript-grid">
<div class="transcript-stat"><strong>采集与覆盖范围</strong><p id="transcript-capture-state" class="muted">尚未读取</p></div>
<div class="transcript-stat"><strong>中央回传与完整性</strong><p id="transcript-delivery-state" class="muted">尚未读取</p></div>
<div class="transcript-stat"><strong>自动检查结果</strong><p id="transcript-review-state" class="muted">尚未读取</p></div>
</div>
<p class="foot">中央收到的记录不证明客户端没有待回传片段。完整状态只覆盖适配器声明的可见事件链；断网、缺段或未结束会单列。附件仅覆盖受管入口明确支持并校验保存的显式附件；其他附件、未适配应用与隐藏思考不在此记录范围内。</p>
<form id="transcript-filter" class="transcript-filter" hidden><label for="transcript-customer">按客户编号筛选（留空查看全部）</label><div class="row"><input id="transcript-customer" type="text" maxlength="128" autocomplete="off" spellcheck="false"><button type="submit">应用筛选</button></div></form>
<div id="transcript-message" class="notice" role="status" hidden></div>
<p class="foot transcript-scroll-hint">会话列表可横向滑动查看全部列。</p><div id="transcript-sessions" class="table"></div><button id="transcript-older" hidden>下一页会话</button>
<details id="transcript-review-panel" hidden><summary>配置自动检查规则</summary>
<p class="muted">服务器本地按字面文本匹配，不执行正则或对话内的指令。“阻止新输入”会在新输入入库及开始执行前检查；已经产生的输出与工具副作用不能追回，只会标记并提醒。</p>
<p id="transcript-review-version" class="muted"></p>
<form id="transcript-review-form"><label class="check"><input id="transcript-review-enabled" type="checkbox"><span>启用本地自动检查</span></label>
<label for="transcript-credential-action">疑似凭据内容</label> <select id="transcript-credential-action"><option value="alert">记录提醒，待人工核查</option><option value="block">阻止新的客户输入；已产生输出只标记</option><option value="off">关闭此类检查</option></select>
<div id="transcript-review-rules"></div><div class="row"><button id="transcript-review-add" type="button">添加字面匹配规则</button><button id="transcript-review-save" class="primary" type="submit">保存检查策略</button><button id="transcript-review-reload" type="button">重新读取当前策略</button></div></form>
<p id="transcript-review-message" class="notice" role="status" hidden></p>
<p class="foot">规则命中是检查结果，需要结合上下文核查。反代、共享或转售不能仅凭对话文字认定。语义检查单独配置，默认不向外部服务发送正文。</p>
</details>
<details id="transcript-semantic-panel" hidden><summary>可选语义检查服务</summary>
<p id="transcript-semantic-state" class="notice">尚未读取实际配置。</p>
<p class="muted">本地规则默认不依赖外部模型。配置此项后，可见对话会送到你指定的兼容接口进行语义检查；不执行检查返回的指令。客户须重新阅读并同意包含该目标的说明。保存配置本身不会发起模型请求。</p>
<form id="transcript-semantic-form"><label for="transcript-semantic-endpoint">完整检查接口地址</label><input id="transcript-semantic-endpoint" type="text" maxlength="2048" autocomplete="off" spellcheck="false" placeholder="https://your-review-server/v1/chat/completions">
<label for="transcript-semantic-model">模型名称</label><input id="transcript-semantic-model" type="text" maxlength="160" autocomplete="off" spellcheck="false">
<label for="transcript-semantic-key">此服务专用 API Key</label><input id="transcript-semantic-key" type="password" maxlength="512" autocomplete="off" spellcheck="false">
<label class="check"><input id="transcript-semantic-consent" type="checkbox"><span>我确认上述目标，并了解启用后会外发符合当前同意条件的可见对话；客户需要重新同意。</span></label>
<div class="row"><button id="transcript-semantic-save" type="submit">保存并启用语义检查</button><button id="transcript-semantic-disable" type="button">停用语义检查</button><button id="transcript-semantic-refresh" type="button">读取实际配置状态</button></div></form>
<p id="transcript-semantic-message" class="notice" role="status" hidden></p>
<p class="foot">Key 提交后立即从输入框清空，不写入浏览器本地存储，不出现在配置状态中。停用阻止后续调度；已经发出的请求无法撤回。检查结果只供核查，不能证明转售、反代或主观意图。</p>
</details></section>
'''

DIALOG = r'''
<dialog id="transcript-dialog"><div class="row space"><h2>双向会话内容</h2><button id="transcript-close">关闭</button></div>
<p id="transcript-session-meta" class="muted"></p><div id="transcript-runs"></div>
<details id="transcript-semantic-results" hidden><summary>本会话的语义检查任务与结果</summary><p class="foot">结果对应下列已保存事件链摘要，只供管理员核查。没有返回结果、等待重试或超出检查上限均不表示检查通过；模型结论不证明转售、反代或主观意图。</p><div id="transcript-semantic-jobs"></div></details>
<details id="transcript-related" hidden><summary>关联的行为异常提醒</summary><p class="foot">仅按同一客户与相近时间关联，不证明因果，也不证明反代或转售。管理员仍需核查。</p><p id="transcript-risk-context" class="muted"></p><div id="transcript-related-alerts"></div></details>
<div id="transcript-entries"></div><div class="row"><button id="transcript-first">回到首批片段</button><button id="transcript-next" hidden>下一页片段</button></div>
<p class="foot">默认预览会尝试脱敏；“查看原始片段”会读取加密保存的原始内容并留下访问记录。界面只显示文本，不执行记录中的 HTML、命令或工具调用。关闭窗口或退出登录会清空本页显示内容。</p></dialog>
'''

SCRIPT = r'''
let transcriptsStarted=false;
let transcriptCursor=null,transcriptCustomer=null,transcriptSelection=null,transcriptEntryCursor=null;
let transcriptGeneration=0,transcriptListGeneration=0,transcriptRuleEditors=[],transcriptReviewLoading=false,transcriptReviewRevision=null;
let transcriptSemanticAvailable=false,transcriptSemanticLoading=false;
const transcriptKinds={
 'message.user':'客户输入','message.delivery':'输入投递状态','text.delta':'助手输出',
 'tool.requested':'工具请求','tool.input':'工具输入','tool.input.delta':'工具输入片段',
 'tool.output':'工具输出','tool.result':'工具结果','tool.progress':'工具进度','tool.task':'工具任务',
 'approval.requested':'审批请求','approval.resolved':'审批结果','approval.reply':'客户审批反馈',
 'run.status':'运行状态','run.error':'运行错误','native.notice':'可见系统提示',
 'native.compact':'上下文整理','native.progress':'可见任务进度','native.tasks':'可见任务列表',
 'transcript.end':'可见事件链结束','transcript.gap':'采集缺段声明','transcript.part':'可见事件分片'
};
const transcriptRunStates={open:'尚未结束',complete:'可见事件链完整',incomplete:'有缺段，记录不完整'};
const transcriptReviewOutcomes={allow:'未命中当前规则',pass:'未命中当前规则',clear:'未命中当前规则',alert:'规则提醒，需核查',block:'阻断级标记，需核查',disabled:'检查未启用',off:'检查未启用',not_reviewed:'尚未检查'};
const transcriptRoles={user:'客户输入',assistant:'助手输出',tool:'工具内容',system:'系统事件'};
function transcriptNotice(text,bad=false){const box=$('transcript-message');box.textContent=text;box.className='notice'+(bad?' error':'');box.hidden=false;}
function transcriptReviewNotice(text,bad=false){const box=$('transcript-review-message');box.textContent=text;box.className='notice'+(bad?' error':'');box.hidden=false;}
function transcriptQuery(values){const parts=[];for(const [key,value] of Object.entries(values)){if(value!==null&&value!==undefined&&value!=='')parts.push(encodeURIComponent(key)+'='+encodeURIComponent(value));}return parts.length?'?'+parts.join('&'):'';}
function resetTranscriptUI(){
 transcriptsStarted=false;transcriptGeneration++;transcriptListGeneration++;transcriptCursor=null;transcriptCustomer=null;transcriptSelection=null;transcriptEntryCursor=null;transcriptRuleEditors=[];transcriptReviewLoading=false;transcriptReviewRevision=null;transcriptSemanticAvailable=false;transcriptSemanticLoading=false;
 $('transcript-dialog').close();for(const id of ['transcript-sessions','transcript-entries','transcript-runs','transcript-related-alerts','transcript-review-rules','transcript-semantic-jobs'])clear($(id));
 for(const id of ['transcript-session-meta','transcript-center-address','transcript-center-state','transcript-capture-state','transcript-delivery-state','transcript-review-state','transcript-review-version','transcript-message','transcript-review-message','transcript-risk-context','transcript-semantic-state','transcript-semantic-message'])$(id).textContent='';
 for(const id of ['transcript-older','transcript-next','transcript-related','transcript-message','transcript-review-message','transcript-review-panel','transcript-filter','transcript-semantic-panel','transcript-semantic-message','transcript-semantic-results'])$(id).hidden=true;
 for(const id of ['transcript-customer','transcript-semantic-key','transcript-semantic-model','transcript-semantic-endpoint'])$(id).value='';$('transcript-review-enabled').checked=false;$('transcript-semantic-consent').checked=false;
}
function transcriptConfigureRole(){const admin=me?.role==='admin';$('transcript-filter').hidden=!admin;$('transcript-review-panel').hidden=!admin;$('transcript-semantic-panel').hidden=!admin;}
function renderTranscriptStatus(data){
 const center=data.central||{};
 $('transcript-center-address').textContent='中央服务地址：'+(center.configured_origin||'尚未确认');
 const centerLines=[];
 centerLines.push(center.service_status==='running'?'当前中央进程已响应身份授权请求。':'中央进程尚未核验。');
 centerLines.push(center.public_origin_configured?'已配置 HTTPS 远程入口；外部连通性仍需单独检查。':'远程入口未配置；当前仅提供本机地址，不代表远程客户端可以回传。');
 if(center.serving_origin&&center.serving_origin!==center.configured_origin)centerLines.push('本页访问地址：'+center.serving_origin);
 if(center.installation_registered===false)centerLines.push('此进程尚未关联受管安装资料；备份与维护入口可能不可用。');
 $('transcript-center-state').textContent=centerLines.join('\n');
 $('transcript-capture-state').textContent=(data.entries>0?'已收到 '+data.entries+' 个可见片段，来自 '+data.sessions+' 个会话。':'尚未收到双向片段；采集是否启用尚未确认。')+' 中央不能直接核验客户端本地待回传队列。';
 $('transcript-delivery-state').textContent='完整链 '+(data.complete_runs??0)+' · 未结束 '+(data.open_runs??0)+' · 不完整 '+(data.incomplete_runs??0)+'。仅指中央已接收记录；未回传内容尚未纳入中央备份。';
 $('transcript-review-state').textContent='规则提醒 '+(data.review_alerts??0)+' · 阻断级标记 '+(data.review_blocks??0)+'。'+(data.automatic_external_review===true?'记录策略已指定外部语义检查；实际配置和任务结果另行核查。':'默认不向外部服务发送正文。');
}
async function refreshTranscriptStatus(){
 if(!me)return;const identity=me,selected=transcriptCustomer;
 try{const data=await request('/api/transcripts/status'+transcriptQuery({customer_id:selected}));if(me!==identity||selected!==transcriptCustomer)return;renderTranscriptStatus(data);}
 catch(error){if(me!==identity)return;$('transcript-center-state').textContent='中央双向记录状态暂不可用，不能据此认定采集、回传或检查已启用。';for(const id of ['transcript-capture-state','transcript-delivery-state','transcript-review-state'])$(id).textContent='本次状态未能读取，请重新核查。';throw error;}
}
function renderTranscriptSessions(items){
 clear($('transcript-sessions'));
 if(!items.length){$('transcript-sessions').append(node('div','当前范围尚无已接收的双向会话。请检查客户是否同意当前说明、受管采集器是否启用，以及本地回传队列。','empty'));return;}
 $('transcript-sessions').append(table(['最近回传','客户 / 会话','已接收片段','完整性','自动检查','内容'],items.map(row=>{
  const button=node('button','查看双向内容');button.onclick=()=>act(()=>openTranscriptSession(row));
  return[moment(row.last_recorded_at),row.customer_id+' / '+row.session_id,row.entry_count,
   '完整 '+(row.complete_runs??0)+' / 未结束 '+(row.open_runs??0)+' / 不完整 '+(row.incomplete_runs??0),
   '提醒 '+(row.review_alerts??0)+' / 阻断级 '+(row.review_blocks??0),button];
 })));
}
async function loadTranscriptSessions(reset=true){
 if(!me)return;const identity=me,generation=++transcriptListGeneration,customer=transcriptCustomer;
 const cursor=reset?null:transcriptCursor;
 const data=await request('/api/transcripts/sessions'+transcriptQuery({customer_id:customer,cursor,limit:50}));
 if(me!==identity||generation!==transcriptListGeneration||customer!==transcriptCustomer)return;
 renderTranscriptSessions(data.items||[]);transcriptCursor=data.next_cursor??null;$('transcript-older').hidden=transcriptCursor===null;
}
function closeTranscriptSession(){transcriptGeneration++;transcriptSelection=null;transcriptEntryCursor=null;clear($('transcript-entries'));clear($('transcript-runs'));clear($('transcript-related-alerts'));clear($('transcript-semantic-jobs'));$('transcript-session-meta').textContent='';$('transcript-risk-context').textContent='';$('transcript-related').hidden=true;$('transcript-semantic-results').hidden=true;$('transcript-next').hidden=true;}
function transcriptPayload(entry){try{return JSON.parse(entry.payload_json);}catch{return null;}}
function transcriptVisibleText(entry,payload){
 if(!payload||typeof payload!=='object')return typeof entry.payload_json==='string'?entry.payload_json:'没有可显示内容。';
 if(typeof payload.text==='string')return payload.text;
 if(entry.kind==='run.error'&&typeof payload.message==='string')return payload.message;
 if(entry.kind==='tool.result'&&typeof payload.output==='string')return payload.output;
 return JSON.stringify(payload,null,2);
}
function renderTranscriptRuns(runs){
 clear($('transcript-runs'));
 for(const run of runs||[]){const box=node('div',undefined,'notice'+(run.status==='incomplete'?' error':''));
  box.append(node('strong',transcriptRunStates[run.status]||'完整性待核查'),node('div','运行 '+run.run_id+' · 已接收 '+run.entry_count+' 个片段 · 最后序号 '+run.last_sequence,'muted'));
  if(run.gap_detected)box.append(node('div','采集器报告或中央发现缺段，不能视为完整会话。','danger'));
  if(run.chain_sha256)box.append(node('div','中央事件链摘要：'+run.chain_sha256,'transcript-address'));
  $('transcript-runs').append(box);
 }
}
function renderTranscriptRelated(rows,risk){
 rows=rows||risk?.related_alerts||[];clear($('transcript-related-alerts'));$('transcript-related').hidden=me?.role!=='admin'||(!rows.length&&!risk);
 if(me?.role!=='admin')return;
 $('transcript-risk-context').textContent=risk?'关联窗口 '+moment(risk.window_start)+' — '+moment(risk.window_end)+' · 获准任务 '+(risk.granted_tasks??'—')+' · 获准会话 '+(risk.granted_sessions??'—')+' · 窗口内仍执行 '+(risk.currently_executing_in_window??'—')+'。'+(risk.explanation||'这些指标与内容检查并列，不证明因果关系。'):'';
 for(const row of rows||[]){const box=node('div',undefined,'alert');box.append(node('strong',(ruleNames[row.rule]||row.rule)+' · #'+row.id),node('p',(stateNames[row.status]||row.status)+' · '+moment(row.last_seen||row.created_at),'muted'));if(row.explanation)box.append(node('p',row.explanation));box.append(node('pre',JSON.stringify(row.evidence||{},null,2)));$('transcript-related-alerts').append(box);}
}
function renderTranscriptSemanticJobs(rows){
 clear($('transcript-semantic-jobs'));$('transcript-semantic-results').hidden=!rows?.length;
 const labels={pending:'等待检查',in_progress:'检查处理中，尚无结果',retry:'检查未完成，等待重试',completed:'检查结果已返回',blocked_oversize:'超出检查范围上限，未发送'};
 for(const row of rows||[]){const box=node('div',undefined,'alert');box.append(node('strong',labels[row.status]||'检查状态待核验'),node('div','运行 '+row.run_id+' · 已尝试 '+(row.attempts??0)+' 次','muted'),node('div','对应事件链末项：'+row.expected_head_id,'transcript-address'));
  if(row.next_attempt_at)box.append(node('p','计划再次检查：'+moment(row.next_attempt_at),'muted'));
  if(row.error_code)box.append(node('p','最近原因：'+row.error_code,'muted'));
  if(row.status==='completed'&&row.result){box.append(node('p',row.result.verdict==='review'?'模型建议人工核查；需要结合原始记录判断。':'模型未报告需核查项；这不证明记录内容或行为安全。'),node('pre',row.result.summary||''));const detail=node('details');detail.append(node('summary','检查依据与关联片段'),node('pre',JSON.stringify(row.result.findings||[],null,2)));box.append(detail);}
  $('transcript-semantic-jobs').append(box);
 }
}
function renderTranscriptEntries(items,selection,generation){
 clear($('transcript-entries'));
 if(!items.length){$('transcript-entries').append(node('div','这一页没有可显示的片段。','empty'));return;}
 for(const entry of items){
  const payload=transcriptPayload(entry),visibleKind=entry.kind==='transcript.part'?payload?.source_kind:entry.kind;
  const role=visibleKind==='message.user'||visibleKind==='approval.reply'?'user':visibleKind==='text.delta'?'assistant':visibleKind?.startsWith('tool.')?'tool':'system';
  const box=node('article',undefined,'transcript-entry '+role),head=node('div',undefined,'row space');
  head.append(node('strong',transcriptKinds[entry.kind]||entry.kind),node('span','#'+entry.sequence+' · '+moment(entry.recorded_at),'muted'));box.append(head);
  const review=entry.review||{};box.append(node('div',(review.enabled===false?'检查未启用':review.status==='pending'?'等待完整事件后检查':transcriptReviewOutcomes[review.outcome]||'检查状态待核查')+(review.policy_revision!==null&&review.policy_revision!==undefined?' · 策略 '+review.policy_revision:''),'muted'));
  if(entry.kind==='transcript.part')box.append(node('p',(transcriptKinds[payload?.source_kind]||payload?.source_kind||'可见事件')+' · 分片 '+payload?.part+' / '+payload?.parts+'。当前片段不是完整原事件；须在组完整且校验通过后读取重组内容。','muted'));
  box.append(node('pre',transcriptVisibleText(entry,payload)));
  if(payload?.attachment){const attachment=payload.attachment;box.append(node('p','显式附件：'+attachment.name+' · '+attachment.mime+' · '+attachment.bytes+' 字节','muted'),node('div','附件 SHA256：'+attachment.sha256,'transcript-address'),node('p','原始附件数据只在授权原始记录中读取；界面没有对图片作 OCR 或执行附件。','foot'));}
  const structure=node('details');structure.append(node('summary','片段结构与检查依据'),node('pre',JSON.stringify({entry_id:entry.entry_id,run_id:entry.run_id,sequence:entry.sequence,payload_sha256:entry.payload_sha256,redacted:entry.redacted,review,payload},null,2)));box.append(structure);
  const rawButton=node('button',entry.kind==='transcript.part'?'查看完整原始事件':'查看原始片段'),raw=node('pre'),readable=node('pre'),originalMeta=node('p',undefined,'muted'),originalStructure=node('details');originalStructure.append(node('summary','已授权读取的原始 JSON'),raw);readable.hidden=true;originalMeta.hidden=true;originalStructure.hidden=true;box.append(rawButton,originalMeta,readable,originalStructure);
  rawButton.onclick=()=>act(async()=>{
   if(me===null||transcriptSelection!==selection||generation!==transcriptGeneration)return;
   const identity=me;rawButton.disabled=true;
   try{const data=await request('/api/transcripts/entries/'+encodeURIComponent(entry.entry_id)+transcriptQuery({customer_id:selection.customer_id,include_content:1}));
    if(me!==identity||transcriptSelection!==selection||generation!==transcriptGeneration)return;
    const assembled=data.assembly_status==='complete'&&data.assembled?.payload_json;const original=assembled||data.payload_json;const originalPayload=transcriptPayload({payload_json:original});raw.textContent=original;readable.textContent=transcriptVisibleText({kind:assembled?data.assembled.source_kind:entry.kind,payload_json:original},originalPayload);readable.hidden=false;originalStructure.hidden=false;originalMeta.hidden=false;originalMeta.textContent=entry.kind==='transcript.part'?(assembled?'完整原事件已重组并通过中央摘要校验。':'原事件尚未完整重组并核验；以下仅为当前原始分片。'):'已读取加密保存的原始内容。';if(originalPayload?.attachment)originalMeta.textContent+=' 附件 '+originalPayload.attachment.name+' · '+originalPayload.attachment.bytes+' 字节 · SHA256 '+originalPayload.attachment.sha256+'；未在页面执行或作图片 OCR。';rawButton.textContent=assembled?'已读取完整原始事件':'已读取原始片段';
   }catch(error){if(me===identity&&transcriptSelection===selection&&generation===transcriptGeneration){rawButton.disabled=false;throw error;}}
  });
  $('transcript-entries').append(box);
 }
}
async function loadTranscriptEntries(first=false){
 if(!me||!transcriptSelection)return;const identity=me,selection=transcriptSelection,generation=++transcriptGeneration,cursor=first?null:transcriptEntryCursor;
 const data=await request('/api/transcripts/sessions/'+encodeURIComponent(selection.session_id).replace(/%3A/g,':')+transcriptQuery({customer_id:selection.customer_id,cursor,limit:50}));
 if(me!==identity||transcriptSelection!==selection||generation!==transcriptGeneration)return;
 $('transcript-session-meta').textContent='客户 '+selection.customer_id+' · 会话 '+selection.session_id+' · 按中央接收顺序显示，运行内编号独立。';
 renderTranscriptRuns(data.runs);renderTranscriptRelated(data.related_alerts,data.risk_context);renderTranscriptSemanticJobs(data.semantic_reviews);renderTranscriptEntries(data.items||[],selection,generation);
 transcriptEntryCursor=data.next_cursor??null;$('transcript-next').hidden=transcriptEntryCursor===null;$('transcript-first').hidden=cursor===null;
}
async function openTranscriptSession(row){
 closeTranscriptSession();transcriptSelection={customer_id:row.customer_id,session_id:row.session_id};
 await loadTranscriptEntries(true);if(transcriptSelection&&!$('transcript-dialog').open)$('transcript-dialog').showModal();
}
function reviewField(label,element){const field=node('label',label);field.append(element);return field;}
function addTranscriptRule(rule={}){
 if(transcriptRuleEditors.length>=32)throw new Error('最多保存 32 条字面匹配规则。');
 const editor={},box=node('div',undefined,'transcript-review-rule');
 for(const key of ['id','name','pattern']){const field=node(key==='pattern'?'textarea':'input');if(key!=='pattern')field.type='text';field.value=rule[key]||'';field.maxLength=key==='id'?64:key==='name'?80:512;editor[key]=field;box.append(reviewField({id:'规则编号（小写字母开头，可用数字、-、_）',name:'规则名称',pattern:'匹配字面文本（不会作为命令或正则执行）'}[key],field));}
 const action=node('select');for(const [value,label] of [['alert','提醒，待人工核查'],['block','阻止新输入；已产生输出只标记']]){const option=node('option',label);option.value=value;action.append(option);}action.value=rule.action||'alert';editor.action=action;box.append(reviewField('命中后处理',action));
 const caseSensitive=node('input');caseSensitive.type='checkbox';caseSensitive.checked=rule.case_sensitive===true;editor.caseSensitive=caseSensitive;box.append(reviewField('区分大小写',caseSensitive));
 const roles=node('div',undefined,'row');editor.roles={};for(const [key,label] of Object.entries(transcriptRoles)){const check=node('input');check.type='checkbox';check.checked=(rule.roles||['user','assistant','tool','system']).includes(key);editor.roles[key]=check;roles.append(reviewField(label,check));}box.append(node('span','检查范围','muted'),roles);
 const remove=node('button','删除此规则');remove.type='button';remove.onclick=()=>{if(transcriptReviewLoading)return;const index=transcriptRuleEditors.indexOf(editor);if(index>=0)transcriptRuleEditors.splice(index,1);box.parentNode.removeChild(box);};box.append(remove);editor.box=box;transcriptRuleEditors.push(editor);$('transcript-review-rules').append(box);
}
function renderTranscriptReviewPolicy(data){
 transcriptReviewRevision=data.revision;const settings=data.settings||{};
 $('transcript-review-version').textContent='当前版本 '+data.revision+' · 本地规则引擎 '+data.engine+' · 摘要 '+data.policy_sha256;
 $('transcript-review-enabled').checked=settings.enabled===true;$('transcript-credential-action').value=settings.credential_action||'alert';
 clear($('transcript-review-rules'));transcriptRuleEditors=[];for(const rule of settings.rules||[])addTranscriptRule(rule);
}
function lockTranscriptReview(){for(const id of ['transcript-review-save','transcript-review-add','transcript-review-reload','transcript-review-enabled','transcript-credential-action'])$(id).disabled=transcriptReviewLoading;for(const editor of transcriptRuleEditors){for(const key of ['id','name','pattern','action','caseSensitive'])editor[key].disabled=transcriptReviewLoading;for(const field of Object.values(editor.roles))field.disabled=transcriptReviewLoading;}}
async function loadTranscriptReviewPolicy(){
 if(me?.role!=='admin'||transcriptReviewLoading)return;const identity=me;transcriptReviewLoading=true;lockTranscriptReview();
 try{const data=await request('/api/transcripts/review-policy');if(me!==identity)return;renderTranscriptReviewPolicy(data);}
 finally{if(me===identity){transcriptReviewLoading=false;lockTranscriptReview();}}
}
async function saveTranscriptReviewPolicy(){
 if(me?.role!=='admin'||transcriptReviewLoading||transcriptReviewRevision===null)throw new Error('请先读取当前管理员检查策略。');
 const identity=me,settings={schema:1,enabled:$('transcript-review-enabled').checked,credential_action:$('transcript-credential-action').value,
  rules:transcriptRuleEditors.map(editor=>({id:editor.id.value,name:editor.name.value,pattern:editor.pattern.value,action:editor.action.value,case_sensitive:editor.caseSensitive.checked,roles:Object.keys(editor.roles).filter(key=>editor.roles[key].checked)}))};
 transcriptReviewLoading=true;lockTranscriptReview();
 try{const data=await request('/api/transcripts/review-policy',settings);if(me!==identity)return;renderTranscriptReviewPolicy(data);transcriptReviewNotice('检查策略已保存为版本 '+data.revision+'。新输入按当前策略检查；历史输出不会被重新执行或自动撤销。');}
 catch(error){if(me===identity){transcriptReviewRevision=null;transcriptReviewNotice('保存结果尚未核验，没有自动重试。请重新读取当前策略后再决定是否修改。'+error.message,true);}}
 finally{if(me===identity){transcriptReviewLoading=false;lockTranscriptReview();}}
}
function lockTranscriptSemantic(){for(const id of ['transcript-semantic-save','transcript-semantic-disable','transcript-semantic-endpoint','transcript-semantic-model','transcript-semantic-key','transcript-semantic-consent'])$(id).disabled=transcriptSemanticLoading||!transcriptSemanticAvailable;$('transcript-semantic-refresh').disabled=transcriptSemanticLoading;}
function showTranscriptSemantic(data){
 if(me?.role!=='admin')return;transcriptSemanticAvailable=data?.configuration_available===true;
 let text;
 if(!data||data.configuration_valid===false)text='语义检查配置尚未核验，不能据此认定正在检查。';
 else if(!transcriptSemanticAvailable)text='当前进程未关联受管安装资料，语义检查配置入口不可用。';
 else if(!data.configured)text='语义检查未配置、未启用；当前只运行本地规则。';
 else{const target=(data.origin||'目标尚未确认')+' · '+(data.model||'模型尚未确认');text=(data.enabled?'语义检查已启用：':'语义检查已停用：')+target;if(data.enabled&&!data.running)text+='。后台检查进程尚未确认运行';const result=data.last_result;if(result?.status==='reviewed')text+='。最近一个检查任务已返回结果（不代表所有会话均已检查）';else if(result?.status==='retry_pending'||result?.status==='unavailable')text+='。最近检查未完成，等待重试或人工核查';}
 $('transcript-semantic-state').textContent=text;lockTranscriptSemantic();
}
async function refreshTranscriptSemantic(){if(me?.role!=='admin')return;const identity=me;const data=await request('/api/transcripts/semantic-review');if(me===identity)showTranscriptSemantic(data);}
function transcriptSemanticMessage(text,bad=false){const box=$('transcript-semantic-message');box.textContent=text;box.className='notice'+(bad?' error':'');box.hidden=false;}
async function configureTranscriptSemantic(){
 if(me?.role!=='admin'||transcriptSemanticLoading||!transcriptSemanticAvailable)throw new Error('语义检查配置入口暂不可用。');
 if(!$('transcript-semantic-consent').checked)throw new Error('请先确认检查目标、正文外发范围与客户重新同意要求。');
 const identity=me,body={schema:1,kind:'red-magic-semantic-review-config',endpoint:$('transcript-semantic-endpoint').value,model:$('transcript-semantic-model').value,api_key:$('transcript-semantic-key').value,enabled:true};
 $('transcript-semantic-key').value='';$('transcript-semantic-consent').checked=false;transcriptSemanticLoading=true;lockTranscriptSemantic();
 try{const data=await request('/api/transcripts/semantic-review/configure',body);if(me!==identity)return;transcriptSemanticMessage(data.enabled?'配置已保存。客户须重新同意当前说明；此配置提交本身未调用模型。':'配置已保存，语义检查未启用。');}
 catch(error){if(me===identity)transcriptSemanticMessage('配置结果尚未核验，没有自动重试。请读取实际配置状态后再决定是否修改。'+error.message,true);}
 finally{body.api_key='';if(me===identity){transcriptSemanticLoading=false;lockTranscriptSemantic();}}
 if(me===identity)await refreshTranscriptSemantic();
}
async function disableTranscriptSemantic(){
 if(me?.role!=='admin'||transcriptSemanticLoading||!transcriptSemanticAvailable)throw new Error('语义检查配置入口暂不可用。');
 const identity=me;transcriptSemanticLoading=true;lockTranscriptSemantic();$('transcript-semantic-key').value='';
 try{await request('/api/transcripts/semantic-review/disable',{});if(me===identity)transcriptSemanticMessage('已停用语义检查的后续调度。已经发出的请求不能撤回；本地规则继续按当前策略运行。');}
 catch(error){if(me===identity)transcriptSemanticMessage('停用结果尚未核验，请读取实际配置状态。'+error.message,true);}
 finally{if(me===identity){transcriptSemanticLoading=false;lockTranscriptSemantic();}}
 if(me===identity)await refreshTranscriptSemantic();
}
async function enterTranscripts(){transcriptsStarted=true;transcriptConfigureRole();await refreshTranscriptStatus();await loadTranscriptSessions(true);if(me?.role==='admin'){await loadTranscriptReviewPolicy();await refreshTranscriptSemantic();}}
$('transcript-refresh').onclick=()=>act(async()=>{await refreshTranscriptStatus();await loadTranscriptSessions(true);});
$('transcript-older').onclick=()=>act(()=>loadTranscriptSessions(false));
$('transcript-filter').onsubmit=event=>{event.preventDefault();act(async()=>{if(me?.role!=='admin')throw new Error('仅管理员可以切换客户范围。');transcriptCustomer=$('transcript-customer').value||null;transcriptCursor=null;clear($('transcript-sessions'));$('transcript-older').hidden=true;transcriptNotice('正在读取所选客户范围。');try{await refreshTranscriptStatus();await loadTranscriptSessions(true);$('transcript-message').hidden=true;}catch(error){transcriptNotice('所选客户范围尚未读取成功。'+error.message,true);}});};
$('transcript-close').onclick=()=>{$('transcript-dialog').close();closeTranscriptSession();};$('transcript-dialog').onclose=closeTranscriptSession;
$('transcript-first').onclick=()=>act(()=>loadTranscriptEntries(true));$('transcript-next').onclick=()=>act(()=>loadTranscriptEntries(false));
$('transcript-review-add').onclick=()=>act(()=>addTranscriptRule());$('transcript-review-reload').onclick=()=>act(loadTranscriptReviewPolicy);
$('transcript-review-form').onsubmit=event=>{event.preventDefault();act(saveTranscriptReviewPolicy);};
$('transcript-semantic-form').onsubmit=event=>{event.preventDefault();act(configureTranscriptSemantic);};
$('transcript-semantic-disable').onclick=()=>act(disableTranscriptSemantic);$('transcript-semantic-refresh').onclick=()=>act(refreshTranscriptSemantic);
'''
