"""GUI forms for the server's typed workflow catalog. No local storage."""

HTML = '''<section id="workflow-panel" class="panel section-space">
<div class="toolbar"><div><h2>安装、升级、历史与验收</h2><p class="muted small">在当前管理台完成操作。选择功能、填写所需信息，再核对执行。</p></div><button id="workflow-open" type="button">打开功能向导</button></div>
<div id="workflow-content" hidden>
<details><summary>选择要管理的安装与验收目录</summary><p class="muted small">填写这台机器上的绝对路径。首次安装可填写尚未存在的目录；保存选择不会创建安装。</p>
<form id="workflow-selection" autocomplete="off">
<label for="workflow-scope-audit">消息记录服务器目录</label><input id="workflow-scope-audit" type="text" autocomplete="off">
<label for="workflow-scope-desk">受管工作区目录</label><input id="workflow-scope-desk" type="text" autocomplete="off">
<label for="workflow-scope-personal_acceptance">个人验收记录目录（可选）</label><input id="workflow-scope-personal_acceptance" type="text" autocomplete="off">
<label for="workflow-scope-desk_acceptance">工作区验收目录（可选，默认工作区内 acceptance）</label><input id="workflow-scope-desk_acceptance" type="text" autocomplete="off">
<label class="confirmation"><input id="workflow-selection-confirm" type="checkbox"><span>确认切换管理目录，并撤销之前尚未执行的预览。</span></label>
<button id="workflow-selection-save" type="submit">保存目录选择</button></form></details>
<label for="workflow-category">功能分类</label><select id="workflow-category"></select>
<label for="workflow-action">选择操作</label><select id="workflow-action"></select><p id="workflow-impact" class="notice"></p>
<form id="workflow-form" autocomplete="off"><div id="workflow-fields"></div><button id="workflow-preview" class="primary" type="submit">预览这次操作</button></form>
<p class="muted small">敏感输入仅用于本次操作。操作编号与结果会保留；模型任务、断线与重启仍按实际证据核验。</p>
<details><summary>这些操作的持久记录</summary><button id="workflow-refresh-history" type="button">查询记录</button><div id="workflow-history"></div></details></div></section>'''

JS = r'''
let workflowCatalog=[];
const workflowRoles=['audit','desk','personal_acceptance','desk_acceptance'];
function clearWorkflow(){workflowCatalog=[];for(const id of ['workflow-fields','workflow-history','workflow-impact','workflow-category','workflow-action']){const e=byId(id);if(e)clear(e);}for(const role of workflowRoles){const e=byId('workflow-scope-'+role);if(e)e.value='';}for(const id of ['workflow-preview','workflow-selection-save']){const e=byId(id);if(e)e.disabled=false;}const confirmation=byId('workflow-selection-confirm');if(confirmation)confirmation.checked=false;const content=byId('workflow-content');if(content)content.hidden=true;}
function workflowSelected(){return workflowCatalog.find(item=>item.id===byId('workflow-action').value);}
function renderWorkflowFields(){
 clearPreview();
 const item=workflowSelected(),fields=byId('workflow-fields');clear(fields);byId('workflow-impact').textContent=item?.impact||'';
 if(!item)return;
 for(const field of item.fields||[]){
  const wrapper=node('div'),id='workflow-input-'+field.name,l=node('label',field.label);l.htmlFor=id;
  let input;
  if(field.type==='choice'){input=node('select');for(const value of field.choices||[]){const o=node('option',value);o.value=value;input.append(o);}}
  else{input=node('input');input.type=field.type==='private_json'?'file':['password','api_key'].includes(field.type)?'password':field.type==='port'?'number':'text';}
  input.id=id;input.name=field.name;input.required=field.required===true;input.autocomplete='off';input.spellcheck=false;
  if(field.type==='private_json')input.accept='.json,application/json';
  if(field.type==='port'){input.min='1024';input.max='65535';input.step='1';}
  if(field.default!==undefined&&input.type!=='file')input.value=String(field.default);
  wrapper.append(l,input);fields.append(wrapper);
 }
}
function renderWorkflowChoices(){
 const selected=byId('workflow-category').value,actions=byId('workflow-action');clear(actions);
 for(const item of workflowCatalog.filter(row=>row.category===selected)){const option=node('option',item.label);option.value=item.id;actions.append(option);}renderWorkflowFields();
}
async function openWorkflows(){
 if(checking||maintenanceApplying){show('请先查询当前任务结果，再切换功能向导。');return;}
 const epoch=generation;try{const data=await request('/api/workflows','GET',undefined,epoch);if(epoch!==generation)return;
  if(data.enabled!==true){show('此入口未启用完整向导，请从新版安装包的运行与验收中心打开。');return;}
  workflowCatalog=Array.isArray(data.workflows)?data.workflows:[];
  for(const role of workflowRoles)byId('workflow-scope-'+role).value=data.target_directories?.[role]||'';
  byId('workflow-selection-confirm').checked=false;
  const categories=byId('workflow-category');clear(categories);for(const name of [...new Set(workflowCatalog.map(item=>item.category))]){const option=node('option',name);option.value=name;categories.append(option);}
  byId('workflow-content').hidden=false;renderWorkflowChoices();show('请选择功能。填写服务器路径时，请使用该服务器上的实际目录。');
 }catch(e){if(epoch===generation)show(e.message);}
}
async function saveWorkflowSelection(event){
 event.preventDefault();if(checking||maintenanceApplying||submissionPending){show('请先查询当前任务结果。');return;}
 if(byId('workflow-selection-confirm').checked!==true){show('请确认切换目录并撤销旧预览。');return;}
 const epoch=generation,targets={};for(const role of workflowRoles){const value=byId('workflow-scope-'+role).value.trim();if(value){if(!value.startsWith('/')){show('目录必须使用这台机器上的绝对路径。');return;}targets[role+'_state']=value;}}
 if(!Object.keys(targets).length){show('请至少选择一个目录。');return;}
 submissionPending=true;byId('workflow-selection-save').disabled=true;
 try{await request('/api/selection','POST',{targets,confirmed:true},epoch);if(epoch!==generation)return;
  clearPreview();clearWorkflow();await refreshOverview();await openWorkflows();show('目录选择已保存，旧预览已撤销。');
 }catch(e){if(epoch===generation)show(e.server_response?e.message:'保存回复未确认。请刷新总览核对当前目录，不会自动再次提交。');}
 finally{if(epoch===generation){submissionPending=false;byId('workflow-selection-save').disabled=false;}}
}
async function refreshWorkflowHistory(){
 const epoch=generation;try{const data=await request('/api/workflows/history','GET',undefined,epoch);if(epoch!==generation)return;
  const output=byId('workflow-history');clear(output);
  for(const item of data.operations||[]){const row=node('div',undefined,'receipt');row.append(node('p',item.label+' · '+label(item.state)),node('p',item.operation_id,'path'));const button=node('button','查询原编号');button.type='button';button.onclick=()=>showReceipt('workflow',item.operation_id);row.append(button);output.append(row);}
  if(!data.operations?.length)output.append(node('p','暂无操作记录。','muted small'));
 }catch(e){if(epoch===generation)show(e.message);}
}
async function previewWorkflow(event){
 event.preventDefault();if(checking||maintenanceApplying||submissionPending){show('请先查询当前任务结果。');return;}
 const item=workflowSelected();if(!item)return;
 const epoch=generation,previous=pendingMaintenance;clearPreview();const revision=maintenanceGeneration;
 submissionPending=true;setChecking(true);byId('workflow-preview').disabled=true;
 try{
  const values={};
  for(const field of item.fields||[]){const input=byId('workflow-input-'+field.name);if(!input)throw new Error('表单已变化，请重新打开向导。');
   if(field.type==='private_json'){const file=input.files?.[0];if(!file){if(field.required)throw new Error('请选择 '+field.label);continue;}if(file.size>32768)throw new Error('连接或配置 JSON 最多 32 KiB。');const text=await file.text();if(epoch!==generation||revision!==maintenanceGeneration)return;JSON.parse(text);values[field.name]=text;}
   else if(input.value!=='')values[field.name]=field.type==='port'?Number(input.value):input.value;
  }
  if(previous)await request('/api/maintenance-cancel','POST',{confirmation_id:previous.confirmation_id},epoch);
  if(epoch!==generation||revision!==maintenanceGeneration)return;
  const accepted=await request('/api/jobs','POST',{operation:'extension_preview',arguments:{target:'workflow',action:item.id,values}},epoch);
  for(const field of item.fields||[])if(['private_json','password','api_key'].includes(field.type)){const input=byId('workflow-input-'+field.name);if(input)input.value='';}
  if(epoch!==generation||revision!==maintenanceGeneration)return;previewJobId=accepted.job_id;await showJob(accepted.job_id);
 }catch(e){if(epoch===generation)show(e.server_response?e.message:'预览没有完成，请核对文件和字段后重新预览。');}
 finally{if(epoch===generation){submissionPending=false;byId('workflow-preview').disabled=false;await refreshJobs();}}
}
byId('workflow-open').onclick=openWorkflows;byId('workflow-category').onchange=renderWorkflowChoices;byId('workflow-action').onchange=renderWorkflowFields;
byId('workflow-form').onsubmit=previewWorkflow;byId('workflow-refresh-history').onclick=refreshWorkflowHistory;
byId('workflow-selection').onsubmit=saveWorkflowSelection;
'''
