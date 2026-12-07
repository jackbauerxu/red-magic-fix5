"""Self-contained, same-origin browser UI for the local operations hub."""
import re


PAGE = r'''<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Red Magic · 运行与验收中心</title>
<style nonce="__NONCE__">
:root{color-scheme:light;--ink:#20242d;--muted:#606876;--red:#a9233b;--line:#dfe3e9;--bg:#f5f6f9;--green:#246543;--amber:#8b6019}
*{box-sizing:border-box}body{margin:0;background:var(--bg);font:15px/1.65 system-ui,-apple-system,"Segoe UI",sans-serif;color:var(--ink)}
header{background:#20242d;color:white;padding:26px max(24px,calc((100vw - 1160px)/2));border-bottom:4px solid var(--red)}
header p{margin:6px 0 0;color:#d3d7de}h1{font-size:27px;margin:0}h2{font-size:19px;margin:0 0 12px}h3{font-size:16px;margin:0 0 8px}
main{max-width:1208px;margin:26px auto;padding:0 24px}.panel,.card{background:white;border:1px solid var(--line);border-radius:12px;padding:22px;box-shadow:0 3px 14px #15254206}
.panel{margin-bottom:22px}.section-space{margin-top:22px}.login{max-width:550px;margin:40px auto}.muted{color:var(--muted)}.small{font-size:13px}.notice{background:#fff7e8;border-left:4px solid #c58b29;padding:12px 16px;margin:14px 0;border-radius:4px}
.toolbar,.actions{display:flex;gap:9px;align-items:center;flex-wrap:wrap}.toolbar{justify-content:space-between;margin-bottom:20px}.actions{margin-top:16px}
button{font:inherit;line-height:1.3;background:#fff;border:1px solid #c8ced7;border-radius:7px;color:var(--ink);padding:10px 14px;cursor:pointer}button:hover{background:#f1f3f7}button.primary{background:var(--red);border-color:var(--red);color:white}button:disabled{opacity:.48;cursor:wait}
input,select{font:inherit;width:100%;border:1px solid #bbc2cd;border-radius:7px;padding:10px 12px;margin:6px 0 15px}label{display:block;font-weight:600}.cards{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:18px}.confirmation{display:flex;gap:10px;align-items:flex-start;margin:16px 0}.confirmation input{width:auto;margin:6px 0}.maintenance-buttons{border-top:1px solid var(--line);padding-top:14px}.danger{color:var(--red)}.receipt{padding:14px 0;border-top:1px solid var(--line)}.receipt p{margin:5px 0}
.card-head{display:flex;justify-content:space-between;gap:12px;align-items:start}.badge{white-space:nowrap;padding:2px 9px;border-radius:14px;background:#edf0f4;color:#505968;font-size:12px}.good{background:#e7f2eb;color:var(--green)}.warn{background:#fff0d8;color:var(--amber)}
.path{overflow-wrap:anywhere;color:var(--muted);font-size:12px}.steps{list-style:none;margin:15px 0;padding:0}.steps li{display:flex;justify-content:space-between;gap:12px;padding:9px 0;border-top:1px solid #eef0f4}.steps small{display:block;color:var(--muted)}
.result{margin-top:16px;border-top:1px solid var(--line);padding-top:14px}.check{padding:10px 0;border-bottom:1px solid #eef0f4}.check p{margin:3px 0}.check strong{font-weight:600}.command{font:12px/1.7 ui-monospace,SFMono-Regular,Consolas,monospace;white-space:pre-wrap;overflow-wrap:anywhere;background:#f4f5f8;border:1px solid var(--line);border-radius:6px;padding:11px}
a{color:var(--red);overflow-wrap:anywhere}details{margin-top:13px}summary{cursor:pointer;color:var(--muted)}pre{white-space:pre-wrap;overflow-wrap:anywhere;font-size:12px;max-height:420px;overflow:auto}#message{min-height:28px;color:var(--red)}.jobs{list-style:none;padding:0;margin:0}.jobs li{padding:12px 0;border-top:1px solid var(--line);display:flex;justify-content:space-between;gap:16px}.job-info{overflow-wrap:anywhere}.job-info small{display:block;color:var(--muted)}[hidden]{display:none!important}footer{max-width:1160px;margin:24px auto 40px;color:var(--muted);font-size:13px;padding:0 24px}@media(max-width:760px){.cards{grid-template-columns:1fr}main{padding:0 14px}header{padding:22px 18px}h1{font-size:23px}.panel,.card{padding:17px}.steps li{display:block}.toolbar{align-items:flex-start}.job-info{max-width:70%}}
</style></head><body>
<header><h1>Red Magic · 运行与验收中心</h1><p>查看已选择的安装，检查运行条件，核对并执行日常维护。</p></header>
<main>
<section id="login-panel" class="panel login"><h2>登录本机运行中心</h2><p class="muted">输入启动终端显示的一次性登录码。登录后，在对应向导中填写该项操作需要的信息。</p>
<label for="login-code">一次性登录码</label><input id="login-code" type="password" autocomplete="off" spellcheck="false" placeholder="从启动终端复制">
<button id="login" class="primary" type="button">登录并查看</button><p id="login-message" role="status"></p></section>
<section id="workspace" hidden>
<div class="toolbar"><div><h2>已选择的模块</h2><span class="muted small">首页只读本地记录；网络诊断需要明确点击。</span></div><div class="actions"><button id="refresh" type="button">刷新总览</button><button id="logout" type="button">退出</button></div></div>
<p id="message" role="status" aria-live="polite"></p>
<div class="notice">运行检查通过不代表真实模型、公网、重连或重启验收通过。真实任务仍需本人完成；维护按钮只执行预览中确认的动作。</div>
<div id="cards" class="cards"></div>
<!--WORKFLOW_FORMS-->
<section id="maintenance-preview" class="panel section-space" hidden><h2>核对后再执行</h2><div id="maintenance-summary"></div><label class="confirmation"><input id="maintenance-confirm" type="checkbox"><span>我已核对所选客户、安装和操作影响，确认执行这一次维护。</span></label><div class="actions"><button id="maintenance-apply" type="button" class="primary" disabled>确认执行</button><button id="maintenance-cancel" type="button">取消这次确认</button></div><p class="muted small">确认仅适用于当前会话与这一次预览。停止或停用服务可能中断正在运行的任务。</p></section>
<section class="panel section-space"><div class="toolbar"><h2>维护记录 · 重开页面后保留</h2><button id="refresh-maintenance" type="button">刷新维护记录</button></div><p class="muted small">执行与成功分别显示。结果未知时先核对原编号和实际状态，页面不会自动重做。</p><div id="maintenance-history"></div><div id="maintenance-result" class="result" hidden></div></section>
<section class="panel section-space"><div class="toolbar"><h2>本次登录的任务记录</h2><button id="refresh-jobs" type="button">查询原任务</button></div><p class="muted small">断线后先查询原结果。页面刷新不会自动重新提交；退出后不展示旧会话资料。任务结束还需看实际维护结论。</p><ul id="jobs" class="jobs"></ul><div id="job-result" class="result" hidden></div></section>
</section></main>
<footer>只管理明确选择的目录。安装、修复、升级、历史、备份与验收由同一管理台的功能向导进入；未执行的真实验收保持未完成。</footer>
<script nonce="__NONCE__">
'use strict';
let csrf='', generation=0, checking=false, submissionPending=false, jobTimer=null;
let maintenanceGeneration=0, previewJobId=null, pendingMaintenance=null, maintenanceApplying=false, historyGeneration=0;
const maintenanceTargets=new Set();
const controllers=new Set();
const actionButtons=new Set();
const statusNames={selected:'已选择，待检查',not_selected:'未选择',not_prepared:'尚未准备',state_invalid:'需核对',not_started:'未开始',pending:'待完成',user_acceptance_recorded:'已记录本人验收',ready:'检查通过',attention:'有待处理项',blocked:'需处理',running:'运行中',stopped:'已停止',disabled:'已停用',not_installed:'未登记',not_configured:'未配置',action_required:'需处理',unavailable:'暂不可用',current:'当前版本',recovery_required:'需恢复核查',pass:'通过',warning:'待处理',not_checked:'未检查',passed:'已记录',failed:'未通过',not_run:'未执行',complete:'任务结束，请看实际结果',queued:'排队中',canceled:'已取消',expired:'已过期',succeeded:'已核验完成',partial:'部分完成，仍需处理',unknown:'结果未知，需核对',accepted:'已受理',synced:'仓库检查完成',enabled:'已启用'};
const evidenceNames={automated:'程序检查',user_attested:'本人确认',not_run:'未执行'};
const resultNodes=new Map();
function byId(id){return document.getElementById(id);}
function node(tag,text,cls){const e=document.createElement(tag);if(text!==undefined)e.textContent=String(text);if(cls)e.className=cls;return e;}
function clear(e){e.textContent='';}
function label(value){return statusNames[value]||'需要查看详细结果';}
function badge(value){return node('span',label(value),'badge '+(['ready','pass','passed'].includes(value)?'good':['blocked','failed','state_invalid','recovery_required'].includes(value)?'warn':''));}
function show(message){byId('message').textContent=message;}
function setChecking(value){checking=value;for(const b of actionButtons)b.disabled=checking;byId('maintenance-apply').disabled=checking||!pendingMaintenance||byId('maintenance-confirm').checked!==true;}
function clearPreview(){maintenanceGeneration++;previewJobId=null;pendingMaintenance=null;clear(byId('maintenance-summary'));byId('maintenance-preview').hidden=true;byId('maintenance-confirm').checked=false;byId('maintenance-apply').disabled=true;}
function resetSession(){generation++;csrf='';submissionPending=false;maintenanceApplying=false;clearPreview();clearWorkflow();maintenanceTargets.clear();setChecking(false);actionButtons.clear();for(const c of controllers)c.abort();controllers.clear();if(jobTimer!==null)clearTimeout(jobTimer);jobTimer=null;resultNodes.clear();for(const id of ['cards','jobs','job-result','maintenance-history','maintenance-result','message','login-message'])clear(byId(id));byId('job-result').hidden=true;byId('maintenance-result').hidden=true;byId('workspace').hidden=true;byId('login-panel').hidden=false;byId('login-code').value='';byId('login').disabled=false;}
async function request(url,method='GET',data,epoch=generation){
 const controller=new AbortController();controllers.add(controller);
 const timeout=setTimeout(()=>controller.abort(),15000);
 try{
  const headers={};if(method==='POST'){headers['Content-Type']='application/json';if(csrf)headers['X-CGK-CSRF']=csrf;}
  const response=await fetch(url,{method,credentials:'same-origin',cache:'no-store',headers,body:data===undefined?undefined:JSON.stringify(data),signal:controller.signal});
  if(epoch!==generation)throw new Error('旧会话已失效');
  const value=await response.json();if(epoch!==generation)throw new Error('旧会话已失效');
  if(!response.ok){if(response.status===401&&url!=='/api/login')resetSession();const problem=new Error(value.error?.message||'检查未能完成，请查询原任务。');problem.server_response=true;problem.reason=value.error?.reason||'';throw problem;}
  return value;
 }finally{clearTimeout(timeout);controllers.delete(controller);}
}
function detail(parent,value){const d=node('details'),s=node('summary','查看结构化检查结果');d.append(s,node('pre',JSON.stringify(value,null,2)));parent.append(d);}
function localEntry(value){try{const u=new URL(value);return u.protocol==='http:'&&u.hostname==='127.0.0.1'&&!u.username&&!u.password&&u.pathname==='/'&&!u.search&&!u.hash?u.origin:null;}catch(e){return null;}}
function renderResult(parent,value){
 clear(parent);parent.append(node('h3',label(value.status||value.result)));
 if(Array.isArray(value.checks))for(const row of value.checks){const e=node('div',undefined,'check');e.append(badge(row.status),node('p',row.message));if(row.next_action)e.append(node('p','下一步：'+row.next_action,'muted small'));parent.append(e);}
 else if(Array.isArray(value.active)&&value.capacities){parent.append(node('p','当前升级记录 '+value.active_count+'/'+value.capacities.active+'；保留档案 '+value.archived_count+'/'+value.capacities.archived));parent.append(node('p','归档保留文件，释放磁盘空间为 0 字节。','muted small'));for(const row of value.active){parent.append(node('p',row.transaction_id+' · '+label(row.phase)+(row.latest?' · 最新记录，保留':''),'small'));}}
 else{if(value.message)parent.append(node('p',value.message));for(const [key,text] of [['active','进程运行'],['enabled','已启用'],['runtime_verified','系统状态已核验'],['application_ready_verified','本机应用已核验'],['scheduler_active','仓库检查任务活动']])if(typeof value[key]==='boolean')parent.append(node('p',text+'：'+(value[key]?'是':'否／尚未核验'),'small'));}
 if(value.model_called===false||value.production_acceptance===false)parent.append(node('p','没有调用模型；此结果不代替实际使用验收。','muted small'));
 detail(parent,value);
}
function renderMaintenancePreview(value){
 if(!value||!value.confirmation_id||!value.operation_id||!['desk','audit','workflow'].includes(value.target))throw new Error('预览结果不完整，请重新选择操作。');
 pendingMaintenance=value;previewJobId=null;byId('maintenance-confirm').checked=false;
 const summary=value.summary||{},output=byId('maintenance-summary');clear(output);
 output.append(node('h3',value.action_label||summary.action_label||'维护操作'));
 output.append(node('p','对象：'+(summary.target_label||({desk:'受管工作区',audit:'消息记录中心',workflow:'所选功能与安装'})[value.target])));
 if(summary.customer_id)output.append(node('p','客户：'+summary.customer_id+'；环境：'+(summary.binding_id||'未标明')));
 if(summary.state_directory)output.append(node('p','所选安装：'+summary.state_directory,'path'));
 if(summary.directory)output.append(node('p','所选目录：'+summary.directory,'path'));
 if(typeof summary.impact==='string')output.append(node('p',summary.impact,'notice'));
 for(const input of Array.isArray(summary.inputs)?summary.inputs:[])output.append(node('p',input.label+'：'+input.value,'small'));
 for(const text of Array.isArray(summary.impact)?summary.impact:[])output.append(node('p',text,'notice'));
 output.append(node('p','本次操作编号：'+value.operation_id,'path'));
 output.append(node('p','请在 '+Math.ceil((value.expires_in||600)/60)+' 分钟内确认；未确认不会执行。','muted small'));
 byId('maintenance-preview').hidden=false;setChecking(checking);show('预览已准备。核对目标和影响后，再勾选确认执行。');
}
function renderMaintenanceReceipt(parent,receipt){
 clear(parent);parent.hidden=false;
 parent.append(node('h3',(receipt.label||'维护操作')+' · '+label(receipt.state)));
 parent.append(node('p','原操作编号：'+receipt.operation_id,'path'));
 if(receipt.message)parent.append(node('p',receipt.message));
 if(['unknown','partial','failed'].includes(receipt.state))parent.append(node('p','先查询原编号并核对实际状态。页面不会自动重新执行。','notice'));
 const result=receipt.result||{};
 if(result.service){const service=result.service;parent.append(node('p','后台进程：'+label(service.status)));for(const [key,text] of [['active','进程正在运行'],['enabled','自动启动已启用'],['runtime_verified','系统管理器状态已核验']])if(typeof service[key]==='boolean')parent.append(node('p',text+'：'+(service[key]?'是':'否／尚未核验'),'small'));}
 if(result.health){parent.append(node('p','本机应用连接：'+(result.health.application_ready_verified===true?'已核验':'尚未通过')));if(result.health.message)parent.append(node('p',result.health.message,'muted small'));}
 if(result.maintenance){parent.append(node('p','每日仓库检查：'+label(result.maintenance.status)));if(typeof result.maintenance.scheduler_active==='boolean')parent.append(node('p','调度器实际活动：'+(result.maintenance.scheduler_active?'是':'否／尚未核验'),'small'));}
 if(result.repository_check){parent.append(node('p','本次仓库检查：'+label(result.repository_check.status)));}
 if(receipt.action?.startsWith('update-'))parent.append(node('p','仅检查并缓存仓库源码；正在运行的软件不会因此自动升级。','muted small'));
 parent.append(node('p','维护结果不代替真实模型、公网访问或开机验收。','muted small'));detail(parent,receipt);
}
function renderOverview(value){
 const cards=byId('cards');clear(cards);resultNodes.clear();actionButtons.clear();maintenanceTargets.clear();
 for(const item of value.cards||[]){
  const card=node('article',undefined,'card'),head=node('div',undefined,'card-head');head.append(node('h2',item.label),badge(item.result||item.status));card.append(head,node('p',item.message||'','muted'));
  if(item.directory)card.append(node('p','所选目录：'+item.directory,'path'));
  if(item.customer_id)card.append(node('p','客户：'+item.customer_id+'；环境：'+item.binding_id,'small'));
  if(item.local_url){const origin=localEntry(item.local_url);if(origin){const p=node('p','本机监听入口：','small'),a=node('a',origin);a.href=origin;a.target='_blank';a.rel='noopener noreferrer';p.append(a);card.append(p,node('p','远程查看需另行转发对应端口；已配置公网域名时请使用原工作区地址。','muted small'));}}
  if(Array.isArray(item.steps)){const steps=node('ul',undefined,'steps');for(const step of item.steps){const li=node('li'),name=node('span',step.label);name.append(node('small',evidenceNames[step.evidence_type]||'证据需核对'));li.append(name,badge(step.status));steps.append(li);}card.append(steps);}
  const actions=node('div',undefined,'actions');for(const action of item.actions||[]){const b=node('button',action.label);b.type='button';b.disabled=checking;b.onclick=()=>submitCheck(item.id,action.id);actionButtons.add(b);actions.append(b);}if(actions.children.length)card.append(actions);
  if(item.history_ready===true&&['desk','audit'].includes(item.id))maintenanceTargets.add(item.id);
  if(item.maintenance_ready===true&&['desk','audit'].includes(item.id)){const controls=node('div',undefined,'maintenance-buttons');controls.append(node('h3','日常维护'),node('p','先预览影响，再确认执行。','muted small'));const buttons=node('div',undefined,'actions');for(const action of item.maintenance_actions||[]){const b=node('button',action.label);b.type='button';b.disabled=checking;b.onclick=()=>previewMaintenance(item.id,action.id);if(['service-stop','service-disable'].includes(action.id))b.className='danger';actionButtons.add(b);buttons.append(b);}controls.append(buttons);card.append(controls);}
  else if(item.selected&&['desk','audit'].includes(item.id))card.append(node('p','准备好原安装后重新打开运行中心，才能预览维护操作。','muted small'));
  if(item.next_command){const d=node('details'),s=node('summary','下一步操作入口');d.append(s,node('p','在安装包所在目录运行；此页面不会执行命令。','muted small'),node('pre',item.next_command,'command'));card.append(d);}
  const result=node('div',undefined,'result');result.hidden=true;resultNodes.set(item.id,result);card.append(result);cards.append(card);
 }
}
async function refreshOverview(){const epoch=generation;try{const data=await request('/api/overview','GET',undefined,epoch);if(epoch!==generation)return;renderOverview(data);show('总览已刷新。诊断或维护仍需明确点击。');if(maintenanceTargets.size)await refreshMaintenance();}catch(e){if(epoch===generation)show(e.message);}}
function scheduleJobs(){if(jobTimer!==null)clearTimeout(jobTimer);jobTimer=setTimeout(()=>{jobTimer=null;if(csrf)refreshJobs();},1200);}
async function refreshJobs(){const epoch=generation;try{const data=await request('/api/jobs','GET',undefined,epoch);if(epoch!==generation)return;const list=byId('jobs');clear(list);let pending=false;for(const item of data.jobs||[]){const li=node('li'),info=node('div',item.label+' · '+label(item.state),'job-info');info.append(node('small','编号：'+item.id));const b=node('button','查看结果');b.type='button';b.onclick=()=>showJob(item.id);li.append(info,b);list.append(li);pending=pending||['queued','running'].includes(item.state);}if(!data.jobs?.length)list.append(node('li','本次登录尚无任务。','muted'));setChecking(pending||submissionPending);if(pending)scheduleJobs();if(previewJobId&&(data.jobs||[]).some(j=>j.id===previewJobId&&['complete','failed','expired','canceled'].includes(j.state)))await showJob(previewJobId);}catch(e){if(epoch===generation)show(e.message);}}
async function showJob(id,target){const epoch=generation;try{const value=await request('/api/jobs/'+encodeURIComponent(id),'GET',undefined,epoch);if(epoch!==generation)return;const result=value.result;const output=resultNodes.get(target)||byId('job-result');if(result?.confirmation_id){if(id===previewJobId)renderMaintenancePreview(result);else show('这是历史预览；请重新选择操作，取得本次确认。');}else if(result?.operation_id&&result.state){renderMaintenanceReceipt(byId('maintenance-result'),result);show('已查询原维护结果；任务结束不等于维护全部成功。');await refreshMaintenance();}else if(result){output.hidden=false;renderResult(output,result);show('已查询原任务结果；不会重新提交检查。');}else if(value.error){if(id===previewJobId)clearPreview();show(value.error.message||'任务未完成。');}else{show('原任务仍在处理，请查询原任务；不会重新提交。');scheduleJobs();}}catch(e){if(epoch===generation)show(e.message);}}
async function submitCheck(target,action){
 if(checking){show('已有检查正在处理，请先查询原任务。');return;}
 const epoch=generation;submissionPending=true;setChecking(true);show('正在提交检查…');
 const operation=['offline','online'].includes(action)?'check':'extension_status';
 const args=operation==='check'?{target,offline:action==='offline'}:{target,section:action};
 try{const accepted=await request('/api/jobs','POST',{operation,arguments:args},epoch);if(epoch!==generation)return;show('检查已受理；可以查询原任务。');await showJob(accepted.job_id,target);}
 catch(e){if(epoch===generation)show('提交结果尚未确认，请点击“查询原任务”。不会自动重新提交。');}
 finally{if(epoch===generation){submissionPending=false;await refreshJobs();}}
}
async function refreshMaintenance(){
 const epoch=generation,revision=++historyGeneration,targets=[...maintenanceTargets];
 const sections=[];
 for(const target of targets){
  const section=node('section',undefined,'receipt');section.append(node('h3',target==='desk'?'受管工作区维护':'消息记录中心维护'));
  try{const data=await request('/api/maintenance/'+target,'GET',undefined,epoch);if(epoch!==generation||revision!==historyGeneration)return;
   for(const item of data.operations||[]){const row=node('div',undefined,'receipt');row.append(node('p',(item.label||'维护操作')+' · '+label(item.state)),node('p','编号：'+item.operation_id,'path'));if(item.message)row.append(node('p',item.message,'small'));const b=node('button','查询原编号');b.type='button';b.onclick=()=>showReceipt(target,item.operation_id);row.append(b);section.append(row);}
   if(!data.operations?.length)section.append(node('p','暂无持久维护记录。若提交结果未确认，请同时查询本次任务，不要重复执行。','muted small'));
  }catch(e){if(epoch!==generation||revision!==historyGeneration)return;section.append(node('p',e.message||'维护记录暂不可读，请核对原安装。','notice'));}
  sections.push(section);
 }
 if(epoch!==generation||revision!==historyGeneration)return;
 const output=byId('maintenance-history');clear(output);if(!sections.length)output.append(node('p','准备并选择现有工作区或记录中心后，可查看其维护记录。','muted small'));else output.append(...sections);
}
async function showReceipt(target,id){const epoch=generation;try{const url=target==='workflow'?'/api/workflows/'+encodeURIComponent(id):'/api/maintenance/'+encodeURIComponent(target)+'/'+encodeURIComponent(id);const receipt=await request(url,'GET',undefined,epoch);if(epoch!==generation)return;renderMaintenanceReceipt(byId('maintenance-result'),receipt);show('已按原编号查询，没有重新执行维护。');}catch(e){if(epoch===generation)show('原编号结果尚未确认：'+e.message+' 请核对本次任务与实际状态，不要重复提交。');}}
async function cancelMaintenance(){
 if(maintenanceApplying||submissionPending){show('提交仍在处理，请先查询原任务；不会重新提交或取消已执行的动作。');return;}
 const current=pendingMaintenance,epoch=generation;clearPreview();
 if(current){try{await request('/api/maintenance-cancel','POST',{confirmation_id:current.confirmation_id},epoch);if(epoch===generation)show('已取消本次确认，没有提交维护动作。');}catch(e){if(epoch===generation)show('本页确认已清除；服务器撤销结果尚未确认。没有提交维护动作，请等待原确认过期后重新预览。');}}
}
async function previewMaintenance(target,action){
 if(checking||maintenanceApplying){show('已有任务正在处理，请先查询原结果。');return;}
 const epoch=generation,previous=pendingMaintenance;clearPreview();const revision=maintenanceGeneration;
 submissionPending=true;setChecking(true);show('正在核对所选安装和操作影响…');
 try{
  if(previous)await request('/api/maintenance-cancel','POST',{confirmation_id:previous.confirmation_id},epoch);
  if(epoch!==generation||revision!==maintenanceGeneration)return;
  const accepted=await request('/api/jobs','POST',{operation:'extension_preview',arguments:{target,action}},epoch);
  if(epoch!==generation||revision!==maintenanceGeneration)return;
  previewJobId=accepted.job_id;await showJob(accepted.job_id);
 }catch(e){if(epoch===generation)show(e.server_response?e.message+' 维护尚未提交。':'维护尚未提交。预览结果未确认，请查询原任务；需要时重新选择操作进行预览。');}
 finally{if(epoch===generation){submissionPending=false;await refreshJobs();}}
}
async function applyMaintenance(){
 if(!pendingMaintenance||byId('maintenance-confirm').checked!==true){show('请先核对预览，并明确勾选本次确认。');return;}
 if(checking||maintenanceApplying||submissionPending){show('已有任务正在处理，请先查询原结果。');return;}
 const current=pendingMaintenance,epoch=generation;maintenanceApplying=true;submissionPending=true;clearPreview();setChecking(true);
 let executionSent=false;
 show('正在提交一次维护，原编号：'+current.operation_id+'。响应丢失时只查询这个编号。');
 try{
  const intent=await request('/api/job-intents','POST',{operation:'extension_apply'},epoch);
  if(epoch!==generation)return;
  executionSent=true;
  const accepted=await request('/api/jobs','POST',{operation:'extension_apply',intent_id:intent.job_id,arguments:{confirmation_id:current.confirmation_id,operation_id:current.operation_id,confirmed:true}},epoch);
  if(epoch!==generation)return;
  await showJob(accepted.job_id);
 }catch(e){if(epoch===generation){if(!executionSent){show((e.server_response?e.message+' ':'')+'维护执行尚未提交；重新核对并预览后再确认。');}else{show((e.server_response?e.message+' ':'')+'提交结果尚未确认。请查询原任务及维护编号 '+current.operation_id+'；不会自动重新提交。');const output=byId('maintenance-result');clear(output);output.hidden=false;output.append(node('p','提交结果待确认，原编号：'+current.operation_id,'notice'));const b=node('button','查询这个原编号');b.type='button';b.onclick=()=>showReceipt(current.target,current.operation_id);output.append(b);}}}
 finally{if(epoch===generation){maintenanceApplying=false;submissionPending=false;await refreshJobs();await refreshMaintenance();}}
}
async function login(){const epoch=generation;byId('login').disabled=true;byId('login-message').textContent='';const code=byId('login-code').value;byId('login-code').value='';try{const data=await request('/api/login','POST',{code},epoch);if(epoch!==generation)return;csrf=data.csrf;byId('login-panel').hidden=true;byId('workspace').hidden=false;await refreshOverview();await refreshJobs();}catch(e){if(epoch===generation)byId('login-message').textContent=e.message;}finally{if(epoch===generation)byId('login').disabled=false;}}
async function logout(){const old=csrf;resetSession();const epoch=generation,controller=new AbortController(),timeout=setTimeout(()=>controller.abort(),15000);let confirmed=false;try{const response=await fetch('/api/logout',{method:'POST',credentials:'same-origin',cache:'no-store',headers:{'Content-Type':'application/json','X-CGK-CSRF':old},body:'{}',signal:controller.signal});confirmed=response.ok||response.status===401;}catch(e){}finally{clearTimeout(timeout);}if(epoch===generation)byId('login-message').textContent=confirmed?'已退出；一次性登录码不能重复使用。重新打开运行中心可取得新码。':'已清除本页显示，但服务器未确认退出。请在启动终端关闭运行中心后重新打开。';}
byId('login').onclick=login;byId('refresh').onclick=refreshOverview;byId('refresh-jobs').onclick=refreshJobs;byId('logout').onclick=logout;
byId('maintenance-confirm').onchange=()=>setChecking(checking);byId('maintenance-apply').onclick=applyMaintenance;byId('maintenance-cancel').onclick=cancelMaintenance;byId('refresh-maintenance').onclick=refreshMaintenance;
byId('login-code').onkeydown=e=>{if(e.key==='Enter')login();};
window.addEventListener('pagehide',resetSession);
async function resume(){const epoch=generation;try{const current=await request('/api/session','GET',undefined,epoch);if(epoch!==generation)return;csrf=current.csrf;byId('login-panel').hidden=true;byId('workspace').hidden=false;await refreshOverview();await refreshJobs();}catch(e){/* First visit intentionally stays on the one-time-code form. */}}
//WORKFLOW_SCRIPT
resume();
</script></body></html>'''


def render(nonce):
    if not isinstance(nonce, str) or not re.fullmatch(r"[A-Za-z0-9_-]{20,100}", nonce):
        raise ValueError("invalid CSP nonce")
    from provisioning import operations_workflow_ui
    return PAGE.replace("__NONCE__", nonce).replace("<!--WORKFLOW_FORMS-->", operations_workflow_ui.HTML).replace("//WORKFLOW_SCRIPT", operations_workflow_ui.JS)
