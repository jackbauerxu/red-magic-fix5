"""Execute shipped backup workflow JS; controlled DOM is not Chromium QA."""
import json
import shutil
import subprocess
import unittest

from provisioning import audit_ui
from tests.test_audit_ui_operations import HARNESS as OPERATIONS_HARNESS


BASE = OPERATIONS_HARNESS.split("async function accepted_reply_lost(){", 1)[0]
BASE = BASE.replace("ms===15000?20:ms", "ms===15000?20:ms===60000?1:ms")
HARNESS = BASE + r'''
const PASSWORD='red-magic-original-secret-password';
function portal(transport){const c=app(transport);c.eval("backupsAvailable=true;backupSnapshot={writes_allowed:true,active_request_id:null};");return c;}
function backupJob(id=A,status='running',action='create',fields={}){return {request_id:id,action,status,created_at:1795330000,parameters:{},result:{},reason:null,confirmation_available:false,confirmation_expires_at:null,...fields};}
function backups(jobs=[],more={}){return {available:true,writes_allowed:true,active_request_id:jobs.find(j=>['running','queued'].includes(j.status))?.request_id||null,jobs,backups:[],restores:[],...more};}
const item={backup_id:A,filename:'Red-Magic-Audit-'+A+'.rma',size:3,sha256:'a'.repeat(64),created_at:1795330000,files:5};
async function lost_create_reply(){
 let current;
 const c=portal(async(path,options)=>{
  if(options.method==='POST'){
   assert.equal(path,'/api/backups/jobs');assert.equal(JSON.parse(options.body).passphrase,PASSWORD);
   assert.equal(c.elements['backup-password'].value,'');assert.equal(c.elements['backup-confirm-password'].value,'');
   current=backupJob(A,'succeeded','create',{result:item});throw new Error('lost response');
  }
  assert.equal(path,'/api/backups');return result(backups([current],{backups:[item]}));
 });
 c.context.password=PASSWORD;c.eval("$('backup-password').value=password;$('backup-confirm-password').value=password");
 await c.eval('createBackup()');assert.equal(c.eval('pendingBackup'),null);
 assert.equal(c.calls.filter(x=>x.method==='POST').length,1);assert.equal(c.ids(),1);
 assert.ok(!c.elements['backup-message'].textContent.includes(PASSWORD));
}
async function explicit_retry_reenters_secret_and_keeps_id(){
 let sends=0,current;
 const c=portal(async(path,options)=>{
  if(options.method==='POST'){const sent=JSON.parse(options.body);assert.equal(sent.request_id,A);assert.equal(sent.action,'create');assert.equal(sent.passphrase,PASSWORD);if(++sends===1)throw new Error('not delivered');current=backupJob(A,'succeeded');return result(current,202);}
  if(path==='/api/backups')return result(backups(current?[current]:[]));
  assert.equal(path,'/api/backups/jobs/'+A);return failure();
 });
 c.context.password=PASSWORD;await c.eval("submitBackup('create',{},password)");
 assert.equal(c.eval('pendingBackup.unconfirmed'),true);assert.ok(!c.eval('JSON.stringify(pendingBackup)').includes(PASSWORD));
 await assert.rejects(c.eval('retryBackup()'),/16/);assert.equal(sends,1);
 await assert.rejects(c.eval("submitBackup('create',{},password)"),/核查/);assert.equal(sends,1);
 c.eval("$('backup-retry-password').value=password");await c.eval('retryBackup()');
 assert.equal(sends,2);assert.equal(c.ids(),1);assert.equal(c.elements['backup-retry-password'].value,'');
}
async function restore_requires_valid_preview_and_checkbox(){
 const c=portal(async()=>{throw new Error('must not POST');});c.context.password=PASSWORD;
 c.context.preview=backupJob(A,'succeeded','preview',{confirmation_available:true,confirmation_expires_at:1795330600,result:{destination:'/private/restores/'+A,files:5}});
 c.eval('showBackupPreview(preview)');
 await assert.rejects(c.eval("submitBackup('restore',{preview_id:preview.request_id,confirmed:true},password)"),/确认/);
 c.eval("$('backup-restore-check').checked=true;selectedPreview.confirmation_available=false");
 await assert.rejects(c.eval("submitBackup('restore',{preview_id:preview.request_id,confirmed:true},password)"),/确认/);
 assert.equal(c.calls.length,0);assert.equal(c.ids(),0);
 assert.match(c.elements['backup-preview-summary'].textContent,/\/private\/restores\//);
}
async function reload_and_other_job_only_query_original(){
 const c=portal(async(path,options)=>{
  if(options.method==='POST')throw new Error('reply lost');
  if(path==='/api/backups')return result(backups([backupJob(B,'succeeded')]));
  assert.equal(path,'/api/backups/jobs/'+A);return result(backupJob(A,'unknown'));
 });
 c.context.password=PASSWORD;await c.eval("submitBackup('create',{},password)");
 await c.eval('refreshBackups()');assert.equal(c.calls.filter(x=>x.method==='POST').length,1);
 assert.ok(c.calls.some(x=>x.path==='/api/backups/jobs/'+A));assert.equal(c.eval('pendingBackup'),null);
}
async function refresh_active_and_expired_barriers(){
 const c=portal(async()=>result(backups([backupJob(A,'running')])));
 await c.eval('refreshBackups()');c.context.password=PASSWORD;
 await assert.rejects(c.eval("submitBackup('create',{},password)"),/核查/);
 assert.equal(c.calls.filter(x=>x.method==='POST').length,0);
 c.context.preview=backupJob(B,'succeeded','preview',{confirmation_available:false});
 c.eval('showBackupPreview(preview)');assert.equal(c.elements['backup-restore'].disabled,true);
 assert.match(c.elements['backup-confirm-state'].textContent,/过期/);
}
async function roles_and_late_admin_snapshot(){
 let respond;const c=portal(async()=>new Promise(resolve=>{respond=resolve;}));
 const pending=c.eval('refreshBackups()');c.eval("$('backup-password').value='private';showLogin();me={role:'customer'}");
 respond(result(backups([backupJob(A,'succeeded')],{backups:[item]})));await pending;
 assert.equal(c.eval('backupSnapshot'),null);assert.equal(c.elements['backup-list'].children.length,0);
 assert.equal(c.elements['backup-password'].value,'');c.context.password=PASSWORD;c.context.item=item;
 await assert.rejects(c.eval("submitBackup('create',{},password)"),/核查/);
 await assert.rejects(c.eval('downloadBackup(item)'));
 assert.equal(c.calls.length,1);
}
async function restored_is_stopped_and_not_navigated(){
 const c=portal(async()=>{throw new Error('no request');});
 c.context.done=backupJob(A,'succeeded','restore',{result:{destination:'/private/restores/'+B,admin_file:'/private/restores/'+B+'/admin.connection.json',unknown_executions:2,service_started:false}});
 c.eval("pendingBackup={request_id:'"+A+"'};observeBackup(done)");
 assert.equal(c.elements['backup-restored-panel'].hidden,false);
 assert.match(c.elements['backup-restored-summary'].textContent,/尚未启动/);
 assert.match(c.elements['backup-restored-summary'].textContent,/旧凭据已撤销/);
 assert.equal(c.context.location.origin,'http://127.0.0.1:17645');assert.equal(c.calls.length,0);
}
async function canceled_picker_has_no_request(){
 const c=portal(async()=>{throw new Error('must not fetch');});c.context.item=item;
 c.context.window.showSaveFilePicker=async()=>{throw Object.assign(new Error('cancel'),{name:'AbortError'});};
 await c.eval('downloadBackup(item)');assert.equal(c.calls.length,0);assert.equal(c.eval('backupDownloading'),false);
 assert.match(c.elements['backup-message'].textContent,/已取消/);
}
async function large_fallback_refuses_before_fetch(){
 const c=portal(async()=>{throw new Error('must not fetch');});c.context.item={...item,size:51*1024*1024};
 await assert.rejects(c.eval('downloadBackup(item)'),/流式保存/);assert.equal(c.calls.length,0);
}
function fileResponse(parts,size,contentType='application/octet-stream'){
 let index=0;return {ok:true,headers:{get:name=>name==='Content-Length'?String(size):name==='Content-Type'?contentType:null},body:{getReader:()=>({read:async()=>index<parts.length?{value:new Uint8Array(parts[index++]),done:false}:{done:true},cancel:async()=>{}})}};
}
async function stream_saved_only_after_complete_close(){
 let wrote=[],closed=false,aborted=false;
 const c=portal(async(path,options)=>{assert.equal(path,'/api/backups/'+A+'/download');assert.equal(options.redirect,'error');assert.equal(options.headers['X-Red-Magic-CSRF'],'fixture-csrf');return fileResponse([[1],[2,3]],3);});
 c.context.item=item;c.context.window.showSaveFilePicker=async()=>({createWritable:async()=>({write:async chunk=>{wrote.push(...chunk);},close:async()=>{closed=true;},abort:async()=>{aborted=true;}})});
 await c.eval('downloadBackup(item)');assert.deepEqual(wrote,[1,2,3]);assert.equal(closed,true);assert.equal(aborted,false);
 assert.match(c.elements['backup-message'].textContent,/完整写入/);
}
async function truncated_stream_aborts_not_saved(){
 let closed=false,aborted=false;
 const c=portal(async()=>fileResponse([[1,2]],3));c.context.item=item;
 c.context.window.showSaveFilePicker=async()=>({createWritable:async()=>({write:async()=>{},close:async()=>{closed=true;},abort:async()=>{aborted=true;}})});
 await assert.rejects(c.eval('downloadBackup(item)'),/未完整/);assert.equal(closed,false);assert.equal(aborted,true);
 assert.ok(!c.elements['backup-message'].textContent.includes('完整写入'));
}
async function changed_header_aborts_before_write(){
 let wrote=false,aborted=false;
 const c=portal(async()=>fileResponse([[1,2,3,4]],4));c.context.item=item;
 c.context.window.showSaveFilePicker=async()=>({createWritable:async()=>({write:async()=>{wrote=true;},close:async()=>{},abort:async()=>{aborted=true;}})});
 await assert.rejects(c.eval('downloadBackup(item)'),/不一致/);assert.equal(wrote,false);assert.equal(aborted,true);
}
async function passwords_invalid_or_mismatched_never_post(){
 const c=portal(async()=>{throw new Error('no request');});
 c.eval("$('backup-password').value='1234567890123456';$('backup-confirm-password').value='not-the-same-password'");
 await assert.rejects(c.eval('createBackup()'),/不一致/);
 for(const value of ['short','1234567890123456\n','1234567890123456\0']){c.context.secret=value;await assert.rejects(c.eval("submitBackup('create',{},secret)"),/16/);}
 assert.equal(c.calls.length,0);
}
async function small_fallback_does_not_claim_disk_write(){
 let clicked=false;const c=portal(async()=>fileResponse([[1,2,3]],3));c.context.item=item;c.context.Blob=Blob;
 const create=c.context.document.createElement;
 c.context.document.createElement=tag=>{const element=create(tag);element.click=()=>{clicked=true;};return element;};
 await c.eval('downloadBackup(item)');assert.equal(clicked,true);
 assert.match(c.elements['backup-message'].textContent,/交给浏览器下载/);
 assert.ok(!c.elements['backup-message'].textContent.includes('完整写入'));
}
async function explicit_expiry_and_absent_receipt_require_new_preview(){
 const reject=(status,code)=>({ok:false,status,json:async()=>({ok:false,error:{code,message:'预览已过期'}})});
 const c=portal(async(path,options)=>{
  if(options.method==='POST')return reject(409,'preview_expired');
  if(path==='/api/backups/jobs/'+A)return reject(404,'operation_not_found');
  assert.equal(path,'/api/backups');return result(backups());
 });
 c.context.password=PASSWORD;c.context.preview=backupJob(B,'succeeded','preview',{confirmation_available:true});
 c.eval("showBackupPreview(preview);$('backup-restore-check').checked=true");
 await c.eval("submitBackup('restore',{preview_id:preview.request_id,confirmed:true},password)");
 assert.equal(c.eval('pendingBackup'),null);assert.equal(c.eval('selectedPreview'),null);
 assert.equal(c.calls.filter(x=>x.method==='POST').length,1);
 assert.match(c.elements['backup-message'].textContent,/重新选择/);
}
const rejected=(status,code)=>({ok:false,status,json:async()=>({ok:false,error:{code,message:'fixed safe server message'}})});
async function second_lookup_wait_cannot_repaint_after_logout(){
 let respond,started;const ready=new Promise(resolve=>{started=resolve;});
 const c=portal(async path=>{
  if(path==='/api/backups')return result(backups([backupJob(B,'succeeded')],{backups:[item]}));
  assert.equal(path,'/api/backups/jobs/'+A);return new Promise(resolve=>{respond=resolve;started();});
 });
 c.eval("pendingBackup={request_id:'"+A+"',action:'create'}");
 const waiting=c.eval('refreshBackups()');await ready;
 c.eval("showLogin();me={role:'customer'}");respond(result(backupJob(A,'unknown')));await waiting;
 assert.equal(c.eval('backupSnapshot'),null);assert.equal(c.elements['backup-list'].textContent,'');
 assert.equal(c.elements['backup-jobs'].textContent,'');assert.equal(c.elements['backup-message'].textContent,'');
}
async function logout_erases_all_backup_metadata(){
 const c=portal(async()=>{throw new Error('no request');});
 c.context.item=item;c.eval("chooseBackup(item);$('backup-availability').textContent='private count';$('backup-confirm-state').textContent='private state';$('backup-lookup').hidden=false;showLogin()");
 for(const name of ['backup-selected','backup-availability','backup-confirm-state','backup-preview-summary','backup-restored-summary'])assert.equal(c.elements[name].textContent,'');
 assert.equal(c.elements['backup-lookup'].hidden,true);assert.equal(c.eval('pendingBackup'),null);
}
async function late_post_and_401_do_not_touch_new_session(){
 for(const status of [202,401]){
  let respond;const c=portal(async()=>new Promise(resolve=>{respond=resolve;}));c.context.password=PASSWORD;
  const waiting=c.eval("submitBackup('create',{},password)");c.eval("showLogin();me={role:'customer'};backupLoading=true");
  respond(status===202?result(backupJob(A,'succeeded'),202):rejected(401,'not_authenticated'));await waiting;
  assert.equal(c.eval('me.role'),'customer');assert.equal(c.eval('backupLoading'),true);
  assert.equal(c.elements['backup-message'].textContent,'');assert.equal(c.calls.length,1);
 }
}
async function explicit_refusal_and_absent_job_display_reason(){
 for(const [code,status] of [['backup_capacity',429],['restore_capacity',429],['operation_capacity',429],['operation_busy',409],['invalid_passphrase',400]]){
  const c=portal(async(path,options)=>options.method==='POST'?rejected(status,code):path==='/api/backups'?result(backups()):rejected(404,'operation_not_found'));
  c.context.password=PASSWORD;await c.eval("submitBackup('create',{},password)");
  assert.equal(c.eval('pendingBackup'),null);assert.match(c.elements['backup-message'].textContent,/服务器未登记/);
  assert.ok(c.elements['backup-message'].textContent.includes(c.eval('backupReasons.'+code)));
  assert.equal(c.calls.filter(x=>x.method==='POST').length,1);
 }
}
async function old_uncertain_post_cannot_be_cleared_by_later_capacity(){
 let posts=0;const c=portal(async(path,options)=>{
  if(options.method==='POST'){if(++posts===1)throw new Error('unknown prior outcome');return rejected(429,'backup_capacity');}
  return path==='/api/backups'?result(backups()):rejected(404,'operation_not_found');
 });
 c.context.password=PASSWORD;await c.eval("submitBackup('create',{},password)");
 c.eval("$('backup-retry-password').value=password");await c.eval('retryBackup()');
 assert.equal(c.eval('pendingBackup.request_id'),A);assert.equal(c.eval('pendingBackup.mayHaveBeenAccepted'),true);
 assert.match(c.elements['backup-message'].textContent,/数量达到/);assert.match(c.elements['backup-message'].textContent,/尚未核验/);
 assert.equal(posts,2);assert.equal(c.ids(),1);
}
async function nonmatching_refusal_status_is_not_definitive(){
 const c=portal(async(path,options)=>options.method==='POST'?rejected(503,'backup_capacity'):path==='/api/backups'?result(backups()):rejected(404,'operation_not_found'));
 c.context.password=PASSWORD;await c.eval("submitBackup('create',{},password)");
 assert.equal(c.eval('pendingBackup.request_id'),A);assert.equal(c.eval('pendingBackup.mayHaveBeenAccepted'),true);
 assert.equal(c.calls.filter(x=>x.method==='POST').length,1);
}
async function logout_during_picker_never_creates_or_fetches_file(){
 let resolvePicker,created=false;const c=portal(async()=>{throw new Error('no request');});c.context.item=item;
 c.context.window.showSaveFilePicker=()=>new Promise(resolve=>{resolvePicker=resolve;});
 const waiting=c.eval('downloadBackup(item)');c.eval("showLogin();me={role:'customer'}");
 resolvePicker({createWritable:async()=>{created=true;}});await waiting;
 assert.equal(created,false);assert.equal(c.calls.length,0);assert.equal(c.eval('backupDownloading'),false);
 assert.equal(c.elements['backup-message'].textContent,'');
}
async function logout_during_download_aborts_without_metadata_or_success(){
 let respond,started,wrote=false,aborted=false,closed=false,signal;
 const ready=new Promise(resolve=>{started=resolve;});
 const c=portal(async(path,options)=>{signal=options.signal;return {ok:true,headers:{get:name=>name==='Content-Length'?'3':'application/octet-stream'},body:{getReader:()=>({read:()=>new Promise(resolve=>{respond=resolve;started();}),cancel:async()=>{}})}};});
 c.context.item=item;c.context.window.showSaveFilePicker=async()=>({createWritable:async()=>({write:async()=>{wrote=true;},close:async()=>{closed=true;},abort:async()=>{aborted=true;}})});
 const waiting=c.eval('downloadBackup(item)');await ready;c.eval("showLogin();me={role:'customer'}");
 respond({value:new Uint8Array([1,2,3]),done:false});await waiting;
 assert.equal(signal.aborted,true);assert.equal(wrote,false);assert.equal(closed,false);assert.equal(aborted,true);
 assert.equal(c.elements['backup-message'].textContent,'');assert.equal(c.eval('backupDownloading'),false);
}
const cases={lost_create_reply,explicit_retry_reenters_secret_and_keeps_id,restore_requires_valid_preview_and_checkbox,reload_and_other_job_only_query_original,refresh_active_and_expired_barriers,roles_and_late_admin_snapshot,restored_is_stopped_and_not_navigated,canceled_picker_has_no_request,large_fallback_refuses_before_fetch,stream_saved_only_after_complete_close,truncated_stream_aborts_not_saved,changed_header_aborts_before_write,passwords_invalid_or_mismatched_never_post,small_fallback_does_not_claim_disk_write,explicit_expiry_and_absent_receipt_require_new_preview,second_lookup_wait_cannot_repaint_after_logout,logout_erases_all_backup_metadata,late_post_and_401_do_not_touch_new_session,explicit_refusal_and_absent_job_display_reason,old_uncertain_post_cannot_be_cleared_by_later_capacity,nonmatching_refusal_status_is_not_definitive,logout_during_picker_never_creates_or_fetches_file,logout_during_download_aborts_without_metadata_or_success};
cases[input.case]().then(()=>process.stdout.write('PASS '+input.case+'\n')).catch(e=>{process.stderr.write(String(e.stack||e)+'\n');process.exitCode=1;});
'''


@unittest.skipUnless(shutil.which("node"), "Node is required for shipped backup UI behavior tests.")
class AuditBackupFrontendTests(unittest.TestCase):
    def run_case(self, name):
        source = audit_ui.PAGE.split('<script nonce="__NONCE__">', 1)[1].split('const restoring=', 1)[0]
        result = subprocess.run([shutil.which("node"), "-e", HARNESS],
            input=json.dumps({"source": source, "case": name}), capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.strip(), "PASS " + name)

    def test_accepted_create_with_lost_reply_queries_and_clears_secret(self): self.run_case('lost_create_reply')
    def test_explicit_retry_requires_secret_and_original_identifier(self): self.run_case('explicit_retry_reenters_secret_and_keeps_id')
    def test_restore_needs_valid_preview_and_explicit_confirmation(self): self.run_case('restore_requires_valid_preview_and_checkbox')
    def test_reload_queries_without_replay_or_guessing_other_job(self): self.run_case('reload_and_other_job_only_query_original')
    def test_active_and_expired_preview_block_new_actions(self): self.run_case('refresh_active_and_expired_barriers')
    def test_customer_barrier_and_logout_discard_late_admin_data(self): self.run_case('roles_and_late_admin_snapshot')
    def test_restored_copy_is_not_automatically_opened_or_activated(self): self.run_case('restored_is_stopped_and_not_navigated')
    def test_cancel_save_picker_does_not_request_file(self): self.run_case('canceled_picker_has_no_request')
    def test_large_fallback_never_loads_whole_file_in_memory(self): self.run_case('large_fallback_refuses_before_fetch')
    def test_stream_success_requires_complete_size_and_closed_writer(self): self.run_case('stream_saved_only_after_complete_close')
    def test_truncated_stream_aborts_writer_without_success(self): self.run_case('truncated_stream_aborts_not_saved')
    def test_changed_download_header_refuses_before_write(self): self.run_case('changed_header_aborts_before_write')
    def test_invalid_or_mismatched_passwords_never_send(self): self.run_case('passwords_invalid_or_mismatched_never_post')
    def test_small_fallback_claims_browser_handoff_not_completed_disk_write(self): self.run_case('small_fallback_does_not_claim_disk_write')
    def test_confirmed_preview_expiry_and_absent_job_requires_new_preview_without_replay(self): self.run_case('explicit_expiry_and_absent_receipt_require_new_preview')
    def test_second_lookup_wait_does_not_repaint_previous_admin_after_logout(self): self.run_case('second_lookup_wait_cannot_repaint_after_logout')
    def test_logout_removes_selected_backup_and_all_hidden_metadata(self): self.run_case('logout_erases_all_backup_metadata')
    def test_late_post_success_or_auth_failure_does_not_change_new_session(self): self.run_case('late_post_and_401_do_not_touch_new_session')
    def test_explicit_preflight_refusal_and_absent_receipt_show_actionable_reason(self): self.run_case('explicit_refusal_and_absent_job_display_reason')
    def test_unknown_prior_post_remains_pending_after_later_capacity_refusal(self): self.run_case('old_uncertain_post_cannot_be_cleared_by_later_capacity')
    def test_wrong_status_with_known_code_does_not_release_uncertain_submission(self): self.run_case('nonmatching_refusal_status_is_not_definitive')
    def test_logout_while_choosing_save_location_does_not_request_old_backup(self): self.run_case('logout_during_picker_never_creates_or_fetches_file')
    def test_logout_during_stream_aborts_writer_without_stale_ui(self): self.run_case('logout_during_download_aborts_without_metadata_or_success')


if __name__ == '__main__': unittest.main()
