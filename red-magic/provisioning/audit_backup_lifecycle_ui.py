"""External encrypted-file import and explicit backup lifecycle controls."""

IMPORT_PANEL = r'''<h3>导入已有加密备份</h3>
<p class="muted">选择其他电脑或终端保存的 Red Magic 记录中心 .rma 文件。上传后先验证口令和完整性，成功才加入备份列表；这一步不会恢复数据或启动服务。</p>
<form id="backup-import-form"><label for="backup-import-file">选择加密备份文件</label><input id="backup-import-file" type="file" accept=".rma,application/octet-stream" required><p id="backup-import-selected" class="muted"></p><label for="backup-import-password">这份备份原来的口令</label><input id="backup-import-password" type="password" minlength="16" maxlength="1024" autocomplete="off" required><button id="backup-import" type="submit">上传并验证备份</button></form>
'''

ARCHIVE_PANEL = r'''<h3>已归档备份</h3><p class="muted">归档保留加密文件，并释放可用备份名额。仍可下载或选择恢复；需要整理磁盘时，可明确确认后删除归档文件。删除不可撤销，请先核对自己的另存副本。</p><div id="backup-archives" class="table"></div>'''

LIFECYCLE_PANEL = r'''<section id="backup-lifecycle-panel" hidden><h3 id="backup-lifecycle-title"></h3><pre id="backup-lifecycle-summary"></pre><p id="backup-lifecycle-explanation" class="notice"></p><form id="backup-lifecycle-form"><p><label><input id="backup-lifecycle-confirm" type="checkbox"> <span id="backup-lifecycle-confirm-text">我已核对这份备份及操作范围。</span></label></p><button id="backup-lifecycle-submit" type="submit" disabled>确认操作</button><button id="backup-lifecycle-cancel" type="button">取消</button></form></section>'''

RESTORE_NEXT_PANEL = r'''<label for="backup-next-port">副本准备使用的端口</label><input id="backup-next-port" type="number" min="1024" max="65535" value="17646"><p class="muted">请在服务器上核对这个端口为空闲。复制下面的命令后，在新版安装包所在目录运行；准备完成后再明确启动副本、核查客户并重新确认同意。</p><button id="backup-copy-setup" type="button" disabled>生成并复制副本准备命令</button><pre id="backup-setup-command"></pre><p id="backup-setup-status" class="muted"></p>'''

SCRIPT = r'''
let selectedBackupLifecycle=null,pendingImportFile=null,backupImportTask=null,restoredBackupDetails=null;
const backupLifecycleActions=new Set(['archive','unarchive','delete','reconcile']);
const backupStorageLabels={active:'可用备份',archived:'归档文件',missing:'文件缺失',ambiguous:'两处均有文件，需核查',unavailable:'文件状态需核查'};
Object.assign(backupActions,{import:'导入加密备份',archive:'归档备份',unarchive:'放回可用备份',delete:'删除归档备份',reconcile:'核对并修正登记'});
Object.assign(backupReasons,{
 archive_capacity:'归档数量已达上限。请先下载另存并核对，再明确选择删除不需要的归档。',
 backup_capacity:'可用备份数量达到上限。可以先归档旧备份；目录中的未登记文件需要管理员核查。',
 backup_not_found:'未找到这份已登记备份，请刷新列表并核对原任务。',
 backup_state_conflict:'这份备份的分类已变化，请刷新列表后重新选择操作。',
 backup_archive_required:'只有归档备份可以删除，请先归档并核对另存副本。',
 output_exists:'目标位置已有文件，未覆盖；请核对原任务和文件存放位置。',
 import_timeout:'上传连接等待超时，未确认导入成功。请先查询原编号。',
 import_incomplete:'上传没有完整结束，未确认导入成功。请查询原操作结果。',
 import_too_large:'备份文件超过支持的大小，未继续导入。',
 backup_failed:'操作未完成，请核查原任务和文件状态；没有自动重新执行。'
});
Object.assign(backupPreflightRejections,{archive_capacity:429,backup_state_conflict:409,backup_archive_required:409});
function backupLifecycleEnabled(){return Number.isInteger(backupSnapshot?.capacities?.archives);}
function resetBackupLifecycleUI(){
 if(backupImportTask){backupImportTask.cancelled=true;backupImportTask.controller.abort();}
 backupImportTask=null;pendingImportFile=null;selectedBackupLifecycle=null;
 $('backup-import-file').value='';$('backup-import-password').value='';
 $('backup-import-selected').textContent='';clear($('backup-archives'));
 restoredBackupDetails=null;$('backup-next-port').value='17646';$('backup-setup-command').textContent='';$('backup-setup-status').textContent='';$('backup-copy-setup').disabled=true;
 clearBackupLifecycleSelection();
}
function clearBackupLifecycleSelection(){selectedBackupLifecycle=null;$('backup-lifecycle-panel').hidden=true;$('backup-lifecycle-confirm').checked=false;for(const id of ['backup-lifecycle-title','backup-lifecycle-summary','backup-lifecycle-explanation'])$(id).textContent='';}
function updateBackupLifecycleControls(){
 const locked=backupLocked();$('backup-import').disabled=locked||!backupLifecycleEnabled();
 $('backup-lifecycle-submit').disabled=locked||!selectedBackupLifecycle||!$('backup-lifecycle-confirm').checked;
 const needsPassword=!!pendingBackup&&!backupLifecycleActions.has(pendingBackup.action);
 $('backup-retry-password').hidden=!needsPassword;$('backup-retry-password').required=needsPassword;
 $('backup-retry-label').hidden=!needsPassword;
 $('backup-retry-hint').textContent=needsPassword?'仅在核对原编号后重试。填写首次提交时的同一口令；已受理的操作不会改用新口令。':'仅在核对原编号后重试同一整理操作；不会自动创建新编号或扩大范围。';
}
function selectedImportFile(){
 const file=$('backup-import-file').files?.[0];
 if(!file||!Number.isSafeInteger(file.size)||file.size<1||file.size>522*1024*1024)throw new Error('请选择不超过 522 MiB 的记录中心加密备份文件。');
 return file;
}
function showRestoreNextSteps(data){
 restoredBackupDetails=data?.status==='restored_stopped'&&data?.service_started===false&&typeof data?.destination==='string'?{destination:data.destination}:null;
 $('backup-copy-setup').disabled=!restoredBackupDetails;$('backup-next-port').value='17646';$('backup-setup-command').textContent='';$('backup-setup-status').textContent='';
}
async function copyRestoreSetup(){
 if(me?.role!=='admin'||!restoredBackupDetails)throw new Error('请先查看已成功恢复的停止状态副本。');
 const port=String($('backup-next-port').value).trim();if(!/^\d{1,5}$/.test(port)||Number(port)<1024||Number(port)>65535)throw new Error('请输入 1024–65535 之间的空闲端口。');
 const identity=me,details=restoredBackupDetails,quoted="'"+details.destination.replace(/'/g,"'\\''")+"'";
 const command='bash ./Red-Magic-Setup.run --audit --state-dir '+quoted+' --action setup --port '+Number(port);
 $('backup-setup-command').textContent=command;
 $('backup-setup-status').textContent='命令已生成；尚未执行，也未核验端口或启动副本。';
 if(typeof navigator!=='undefined'&&navigator.clipboard?.writeText){try{await navigator.clipboard.writeText(command);if(me===identity&&restoredBackupDetails===details)$('backup-setup-status').textContent='准备命令已复制。请到服务器安装包目录执行；尚未核验端口或启动副本。';}catch{if(me===identity&&restoredBackupDetails===details)$('backup-setup-status').textContent='无法自动复制，请手动复制上面的命令；尚未执行或启动副本。';}}
}
function chooseBackupLifecycle(item,action,expected){
 if(!backupLifecycleActions.has(action)||backupLocked()||!backupLifecycleEnabled())throw new Error('请先核查当前任务，再整理备份。');
 if(action==='delete'&&expected!=='archived')throw new Error('请先归档，再明确选择删除归档文件。');
 selectedBackupLifecycle={item,action,expected};$('backup-lifecycle-panel').hidden=false;$('backup-lifecycle-confirm').checked=false;
 $('backup-lifecycle-title').textContent=backupActions[action];
 $('backup-lifecycle-summary').textContent=['文件：'+item.filename,'编号：'+item.backup_id,'大小：'+backupBytes(item.size),'摘要：'+item.sha256,'当前文件位置：'+(backupStorageLabels[item.storage_status||expected]||'需核查')].join('\n');
 const descriptions={archive:'将这份加密文件移入归档，释放可用备份名额。文件保留，原记录中心不变。',unarchive:'将这份加密文件放回可用备份列表，需要一个可用名额。文件不会被复制或覆盖。',delete:'永久删除这份服务器归档文件并移除登记；原操作编号仍保留。如果文件已缺失，只清理相应失效登记。此操作不能撤销，不删除客户消息库或恢复副本。',reconcile:'校验两个固定位置中的唯一文件及完整摘要，修正这份已登记备份的分类。不会自动接管陌生文件，也不会删除文件。'};
 $('backup-lifecycle-explanation').textContent=descriptions[action];
 $('backup-lifecycle-confirm-text').textContent=action==='delete'?'我已核对另存副本，并确认永久删除这份服务器归档；文件缺失时清理相应登记。':'我已核对这份备份及上述操作范围。';
 $('backup-lifecycle-submit').textContent=action==='delete'?'确认永久删除':'确认'+backupActions[action];updateBackupControls();
}
async function submitBackupLifecycle(){
 if(!selectedBackupLifecycle||!$('backup-lifecycle-confirm').checked)throw new Error('请先核对备份并勾选操作确认。');
 const {item,action}=selectedBackupLifecycle;
 await submitBackup(action,{backup_id:item.backup_id,sha256:item.sha256,confirmed:true},null);
}
function renderBackupCollection(target,items,expected){
 clear($(target));if(!items?.length){$(target).append(node('div',expected==='active'?'尚无已登记的可用备份。':'尚无归档备份。','empty'));return;}
 $(target).append(table(['备份','时间','大小','位置','操作'],items.map(item=>{
  const group=node('div',undefined,'row'),actual=item.storage_status||expected;
  const usable=['active','archived'].includes(actual),consistent=actual===expected;
  const add=(text,fn,disabled)=>{const button=node('button',text);button.disabled=disabled;button.onclick=()=>act(fn);group.append(button);};
  if(usable&&consistent){
   add('下载另存',()=>downloadBackup(item),backupDownloading);
   add('恢复这份备份',async()=>chooseBackup(item),backupLocked());
   if(backupLifecycleEnabled())add(expected==='active'?'移入归档':'放回可用备份',async()=>chooseBackupLifecycle(item,expected==='active'?'archive':'unarchive',expected),backupLocked());
  }else if(usable&&backupLifecycleEnabled())add('核对并修正登记',async()=>chooseBackupLifecycle(item,'reconcile',expected),backupLocked());
  if(expected==='archived'&&backupLifecycleEnabled()&&(consistent||actual==='missing'))add(actual==='missing'?'清理失效登记':'删除归档',async()=>chooseBackupLifecycle(item,'delete',expected),backupLocked());
  if(!group.children.length)group.append(node('span','请核查原任务与服务器文件。','muted'));
  return[item.filename,moment(item.created_at),backupBytes(item.size),(backupStorageLabels[actual]||'需核查')+(consistent?'':'；登记待核对'),group];
 })));
}
async function importBackup(){
 const identity=me,file=selectedImportFile();let password=$('backup-import-password').value;
 try{
  backupPassword(password);if(backupLocked()||!backupLifecycleEnabled())throw new Error('请先核查当前任务，暂时不能导入备份。');
  if(typeof crypto?.randomUUID!=='function')throw new Error('当前浏览器不能创建安全操作编号，请使用本机或 HTTPS 入口。');
  pendingBackup={request_id:crypto.randomUUID(),action:'import',parameters:{size:file.size},unconfirmed:false,mayHaveBeenAccepted:false};
  pendingImportFile=file;$('backup-import-file').value='';$('backup-import-selected').textContent='';backupClearPasswords();
  await sendBackupImport({...pendingBackup},password,file);
 }finally{password='';if(me===identity)backupClearPasswords();}
}
async function sendBackupImport(selected,password,file){
 backupPassword(password);if(!file||file.size!==selected.parameters.size)throw new Error('本次上传文件已不在页面中，请先查询原编号；不要改用其他文件重试。');
 const identity=me,task={controller:new AbortController(),cancelled:false};backupImportTask=task;
 backupLoading=true;updateBackupControls();let body=null,encoded=null,metadata=null;
 const deadline=setTimeout(()=>task.controller.abort(),15*60*1000);
 try{
  metadata={request_id:selected.request_id,size:file.size,passphrase:password};password='';
  encoded=new TextEncoder().encode(JSON.stringify(metadata));if(encoded.byteLength>8192)throw new Error('备份口令编码过长，请检查后重试。');
  const length=new Uint8Array(4);new DataView(length.buffer).setUint32(0,encoded.byteLength,false);
  body=new Blob([length,encoded,file],{type:'application/vnd.red-magic.backup-upload-v1'});
  backupMessage('正在上传并验证加密备份（'+backupBytes(file.size)+'）。请保留原编号：'+selected.request_id+'。完成前不要重复提交。');
  const response=await fetch('/api/backups/import',{method:'POST',credentials:'same-origin',cache:'no-store',redirect:'error',headers:{'Content-Type':'application/vnd.red-magic.backup-upload-v1','X-Red-Magic-CSRF':csrf},body,signal:task.controller.signal});
  const data=await response.json();if(me!==identity||task.cancelled)return;
  if(!response.ok||!data.ok){if(response.status===401){showLogin();return;}const error=new Error(data?.error?.message||'导入结果尚未核验。');error.code=data?.error?.code;error.status=response.status;throw error;}
  observeBackup(data.result);
 }catch(error){if(me!==identity||task.cancelled||pendingBackup?.request_id!==selected.request_id)return;
  const definite=Object.hasOwn(backupPreflightRejections,error.code)&&backupPreflightRejections[error.code]===error.status;
  pendingBackup.unconfirmed=true;pendingBackup.rejection=definite?error.code:null;if(!definite)pendingBackup.mayHaveBeenAccepted=true;
  backupMessage((backupReasons[error.code]?backupReasons[error.code]+'\n':'')+'上传或验证结果尚未核验，请查询原编号 '+selected.request_id+'。没有自动重新上传。',true);
 }finally{clearTimeout(deadline);if(metadata)metadata.passphrase='';metadata=null;encoded=null;body=null;password='';if(backupImportTask===task)backupImportTask=null;if(me===identity){backupLoading=false;updateBackupControls();}}
 if(me===identity)await refreshBackups();
}
$('backup-import-form').onsubmit=event=>{event.preventDefault();act(importBackup);};
$('backup-import-file').onchange=()=>{try{const file=selectedImportFile();$('backup-import-selected').textContent=file.name+' · '+backupBytes(file.size);}catch(error){$('backup-import-selected').textContent=error.message;}};
$('backup-lifecycle-form').onsubmit=event=>{event.preventDefault();act(submitBackupLifecycle);};
$('backup-lifecycle-cancel').onclick=()=>{clearBackupLifecycleSelection();updateBackupControls();};
$('backup-lifecycle-confirm').onchange=updateBackupControls;
$('backup-copy-setup').onclick=()=>act(copyRestoreSetup);
'''
