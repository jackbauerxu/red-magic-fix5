"""Execute delivered import/lifecycle JS; DOM substitutes are not browser QA."""
import json
import shutil
import subprocess
import unittest

from provisioning import audit_ui
from tests.test_audit_backup_ui import HARNESS as BACKUP_HARNESS


BASE = BACKUP_HARNESS.split('async function lost_create_reply(){', 1)[0]
BASE = BASE.replace("body:options.body?JSON.parse(options.body):null", "body:typeof options.body==='string'?JSON.parse(options.body):options.body||null")
HARNESS = BASE + r'''
const rejected=(status,code)=>({ok:false,status,json:async()=>({ok:false,error:{code,message:'safe fixed response'}})});
const fullSnapshot=(jobs=[],more={})=>backups(jobs,{archives:[],capacities:{backups:32,archives:128,restores:8},...more});
function lifecycle(transport){const c=portal(transport);Object.assign(c.context,{Blob,TextEncoder,Uint8Array,DataView});c.eval('backupSnapshot.capacities={backups:32,archives:128,restores:8}');return c;}
function localFile(){const file=new Blob([new Uint8Array([7,8,9])]);file.name='original-secret-name.rma';return file;}
function chooseFile(c,file=localFile()){c.elements['backup-import-file'].files=[file];c.context.password=PASSWORD;c.eval("$('backup-import-password').value=password");return file;}
async function unpack(body){assert.ok(body instanceof Blob);const bytes=Buffer.from(await body.arrayBuffer()),n=bytes.readUInt32BE(0);return {meta:JSON.parse(bytes.subarray(4,4+n).toString('utf8')),bytes:bytes.subarray(4+n)};}
async function valid_upload_is_framed_and_clears_secret(){
 let current;const c=lifecycle(async(path,options)=>{
  if(options.method==='POST'){
   assert.equal(path,'/api/backups/import');assert.equal(options.headers['Content-Type'],'application/vnd.red-magic.backup-upload-v1');
   assert.equal(options.headers['X-Red-Magic-CSRF'],'fixture-csrf');assert.equal(options.redirect,'error');
   const payload=await unpack(options.body);assert.deepEqual(payload.meta,{request_id:A,size:3,passphrase:PASSWORD});assert.deepEqual([...payload.bytes],[7,8,9]);
   assert.equal(c.elements['backup-import-password'].value,'');assert.equal(c.elements['backup-import-file'].value,'');
   current=backupJob(A,'succeeded','import',{parameters:{size:3},result:item});return result(current,202);
  }return result(fullSnapshot([current],{backups:[{...item,storage_status:'active'}]}));
 });chooseFile(c);await c.eval('importBackup()');
 assert.equal(c.eval('pendingBackup'),null);assert.equal(c.eval('pendingImportFile'),null);assert.equal(c.ids(),1);
 assert.ok(!c.elements['backup-message'].textContent.includes(PASSWORD));assert.ok(!c.elements['backup-message'].textContent.includes('original-secret-name'));
}
async function accepted_upload_lost_reply_only_queries(){
 let current;const c=lifecycle(async(path,options)=>{if(options.method==='POST'){current=backupJob(A,'succeeded','import',{result:item});throw new Error('reply lost');}assert.equal(path,'/api/backups');return result(fullSnapshot([current],{backups:[item]}));});
 chooseFile(c);await c.eval('importBackup()');assert.equal(c.eval('pendingBackup'),null);assert.equal(c.eval('pendingImportFile'),null);assert.equal(c.calls.filter(x=>x.method==='POST').length,1);
}
async function unknown_import_retry_uses_original_file_and_id(){
 let sends=0,current;const c=lifecycle(async(path,options)=>{
  if(options.method==='POST'){const payload=await unpack(options.body);assert.equal(payload.meta.request_id,A);assert.equal(payload.meta.passphrase,PASSWORD);assert.deepEqual([...payload.bytes],[7,8,9]);if(++sends===1)throw new Error('unknown');current=backupJob(A,'succeeded','import',{result:item});return result(current,202);}
  return path==='/api/backups'?result(fullSnapshot(current?[current]:[])):rejected(404,'operation_not_found');
 });const file=chooseFile(c);await c.eval('importBackup()');assert.equal(c.eval('pendingImportFile'),file);assert.equal(c.eval('pendingBackup.mayHaveBeenAccepted'),true);
 await assert.rejects(c.eval('retryBackup()'),/16/);assert.equal(sends,1);
 c.elements['backup-import-file'].files=[new Blob(['different'])];c.eval("$('backup-retry-password').value=password");await c.eval('retryBackup()');
 assert.equal(c.ids(),1);assert.equal(sends,2);assert.equal(c.eval('pendingImportFile'),null);
}
async function explicit_import_capacity_releases_only_confirmed_absence(){
 const c=lifecycle(async(path,options)=>options.method==='POST'?rejected(429,'backup_capacity'):path==='/api/backups'?result(fullSnapshot()):rejected(404,'operation_not_found'));
 chooseFile(c);await c.eval('importBackup()');assert.equal(c.eval('pendingBackup'),null);assert.equal(c.eval('pendingImportFile'),null);assert.match(c.elements['backup-message'].textContent,/归档/);assert.equal(c.calls.filter(x=>x.method==='POST').length,1);
}
async function logout_aborts_upload_and_discards_old_response(){
 let respond,started,signal;const ready=new Promise(resolve=>{started=resolve;});const c=lifecycle(async(path,options)=>{signal=options.signal;return new Promise(resolve=>{respond=resolve;started();});});
 chooseFile(c);const wait=c.eval('importBackup()');await ready;c.eval("showLogin();me={role:'customer'};backupLoading=true");
 respond(result(backupJob(A,'succeeded','import',{result:item}),202));await wait;
 assert.equal(signal.aborted,true);assert.equal(c.eval('pendingImportFile'),null);assert.equal(c.eval('backupLoading'),true);
 assert.equal(c.elements['backup-message'].textContent,'');assert.equal(c.elements['backup-import-selected'].textContent,'');assert.equal(c.calls.length,1);
}
async function invalid_size_role_and_readonly_refuse_before_upload(){
 const c=lifecycle(async()=>{throw new Error('no request');});chooseFile(c,{size:523*1024*1024,name:'big.rma'});await assert.rejects(c.eval('importBackup()'),/522/);
 chooseFile(c);c.eval("me={role:'customer'}");await assert.rejects(c.eval('importBackup()'),/核查/);
 c.eval("me={role:'admin'};backupSnapshot.writes_allowed=false");chooseFile(c);await assert.rejects(c.eval('importBackup()'),/核查/);
 assert.equal(c.calls.length,0);assert.equal(c.ids(),0);
}
async function delete_requires_concrete_confirmation_and_null_password(){
 let current;const c=lifecycle(async(path,options)=>{if(options.method==='POST'){const body=JSON.parse(options.body);assert.deepEqual(body,{action:'delete',request_id:A,parameters:{backup_id:B,sha256:'a'.repeat(64),confirmed:true},passphrase:null});current=backupJob(A,'succeeded','delete',{result:{backup_id:B,sha256:item.sha256,storage_status:'deleted',already_missing:false}});return result(current,202);}return result(fullSnapshot([current]));});
 c.context.archived={...item,backup_id:B,storage_status:'archived'};c.eval("chooseBackupLifecycle(archived,'delete','archived')");
 assert.match(c.elements['backup-lifecycle-summary'].textContent,new RegExp(B));assert.match(c.elements['backup-lifecycle-explanation'].textContent,/不可撤销|不能撤销/);
 await assert.rejects(c.eval('submitBackupLifecycle()'),/勾选/);assert.equal(c.calls.length,0);
 c.eval("$('backup-lifecycle-confirm').checked=true");await c.eval('submitBackupLifecycle()');assert.equal(c.elements['backup-lifecycle-panel'].hidden,true);assert.equal(c.eval('pendingBackup'),null);
}
async function active_file_cannot_be_deleted_from_ui(){
 const c=lifecycle(async()=>{throw new Error('no request');});c.context.item=item;
 assert.throws(()=>c.eval("chooseBackupLifecycle(item,'delete','active')"),/先归档/);assert.equal(c.calls.length,0);
}
async function lifecycle_unknown_retry_keeps_id_without_password(){
 let sends=0,current;const c=lifecycle(async(path,options)=>{if(options.method==='POST'){const body=JSON.parse(options.body);assert.equal(body.request_id,A);assert.equal(body.action,'archive');assert.equal(body.passphrase,null);if(++sends===1)throw new Error('lost');current=backupJob(A,'succeeded','archive',{result:{backup_id:B,sha256:item.sha256,storage_status:'archived'}});return result(current,202);}return path==='/api/backups'?result(fullSnapshot(current?[current]:[])):rejected(404,'operation_not_found');});
 c.context.item={...item,backup_id:B};c.eval("chooseBackupLifecycle(item,'archive','active');$('backup-lifecycle-confirm').checked=true");await c.eval('submitBackupLifecycle()');
 assert.equal(c.elements['backup-retry-password'].required,false);assert.equal(c.elements['backup-retry-password'].hidden,true);await c.eval('retryBackup()');assert.equal(sends,2);assert.equal(c.ids(),1);
}
async function moved_file_offers_reconcile_instead_of_restore(){
 const c=lifecycle(async()=>{throw new Error('no request');});c.context.items=[{...item,storage_status:'archived'}];c.eval('renderBackups(items)');
 assert.match(c.elements['backup-list'].textContent,/核对并修正登记/);assert.ok(!c.elements['backup-list'].textContent.includes('恢复这份备份'));assert.ok(!c.elements['backup-list'].textContent.includes('删除归档'));
}
async function missing_archive_and_ambiguous_file_have_distinct_actions(){
 const c=lifecycle(async()=>{throw new Error('no request');});c.context.items=[{...item,storage_status:'missing'}];c.eval("renderBackupCollection('backup-archives',items,'archived')");assert.match(c.elements['backup-archives'].textContent,/清理失效登记/);
 c.context.items=[{...item,storage_status:'ambiguous'}];c.eval("renderBackupCollection('backup-archives',items,'archived')");assert.ok(!c.elements['backup-archives'].textContent.includes('清理失效登记'));assert.match(c.elements['backup-archives'].textContent,/核查/);
}
async function archived_files_keep_download_restore_and_explicit_delete(){
 const c=lifecycle(async()=>{throw new Error('no request');});c.context.items=[{...item,storage_status:'archived'}];c.eval("renderBackupCollection('backup-archives',items,'archived')");
 const text=c.elements['backup-archives'].textContent;for(const label of ['下载另存','恢复这份备份','放回可用备份','删除归档'])assert.ok(text.includes(label));
}
async function logout_clears_lifecycle_and_archive_metadata(){
 const c=lifecycle(async()=>{throw new Error('no request');});c.context.item={...item,storage_status:'archived'};
 c.eval("chooseBackupLifecycle(item,'delete','archived');renderBackupCollection('backup-archives',[item],'archived');$('backup-import-selected').textContent='private filename';showLogin()");
 for(const id of ['backup-lifecycle-title','backup-lifecycle-summary','backup-lifecycle-explanation','backup-archives','backup-import-selected'])assert.equal(c.elements[id].textContent,'');
 assert.equal(c.elements['backup-lifecycle-panel'].hidden,true);assert.equal(c.eval('selectedBackupLifecycle'),null);
}
async function json_submission_cannot_bypass_file_import(){
 const c=lifecycle(async()=>{throw new Error('no request');});c.context.password=PASSWORD;
 await assert.rejects(c.eval("submitBackup('import',{size:3},password)"),/文件导入/);assert.equal(c.calls.length,0);assert.equal(c.ids(),0);
}
async function restored_setup_command_quotes_directory_and_never_starts_service(){
 const c=lifecycle(async()=>{throw new Error('no request');});c.context.details={status:'restored_stopped',service_started:false,destination:"/private/owner's backup/restore"};
 c.eval('showRestoreNextSteps(details)');await c.eval('copyRestoreSetup()');
 assert.equal(c.elements['backup-setup-command'].textContent,"bash ./Red-Magic-Setup.run --audit --state-dir '/private/owner'\\''s backup/restore' --action setup --port 17646");
 assert.match(c.elements['backup-setup-status'].textContent,/尚未执行/);assert.equal(c.calls.length,0);
 c.eval("$('backup-next-port').value='0'");await assert.rejects(c.eval('copyRestoreSetup()'),/1024/);
 c.eval('showLogin()');assert.equal(c.elements['backup-setup-command'].textContent,'');await assert.rejects(c.eval('copyRestoreSetup()'),/停止状态/);
}
async function delayed_clipboard_result_cannot_repaint_after_logout(){
 let respond;const c=lifecycle(async()=>{throw new Error('no request');});c.context.navigator={clipboard:{writeText:()=>new Promise(resolve=>{respond=resolve;})}};
 c.context.details={status:'restored_stopped',service_started:false,destination:'/private/new-copy'};c.eval('showRestoreNextSteps(details)');
 const waiting=c.eval('copyRestoreSetup()');c.eval("showLogin();me={role:'customer'}");respond();await waiting;assert.equal(c.elements['backup-setup-status'].textContent,'');assert.equal(c.calls.length,0);
}
async function old_wrapper_cleanup_cannot_erase_new_session_passwords(){
 for(const action of ['create','preview','restore','import']){
  let respond,started;const ready=new Promise(resolve=>{started=resolve;});
  const c=lifecycle(async()=>new Promise(resolve=>{respond=resolve;started();}));c.context.password=PASSWORD;
  if(action==='import')chooseFile(c);else if(action==='create')c.eval("$('backup-password').value=password;$('backup-confirm-password').value=password");
  else if(action==='preview'){c.context.item=item;c.eval("chooseBackup(item);$('backup-preview-password').value=password");}
  else{c.context.preview=backupJob(B,'succeeded','preview',{confirmation_available:true});c.eval("showBackupPreview(preview);$('backup-restore-check').checked=true;$('backup-restore-password').value=password");}
  const waiting=c.eval(action+'Backup()');await ready;c.eval("showLogin();me={role:'admin'};$('backup-password').value='new session secret';$('backup-import-password').value='new import secret'");
  respond(result(backupJob(A,'succeeded',action),202));await waiting;
  assert.equal(c.elements['backup-password'].value,'new session secret');assert.equal(c.elements['backup-import-password'].value,'new import secret');
 }
}
async function changed_classification_requires_fresh_selection_after_explicit_refusal(){
 for(const code of ['backup_state_conflict','backup_archive_required']){
  const c=lifecycle(async(path,options)=>options.method==='POST'?rejected(409,code):path==='/api/backups'?result(fullSnapshot()):rejected(404,'operation_not_found'));
  c.context.item={...item,backup_id:B,storage_status:'archived'};c.eval("chooseBackupLifecycle(item,'delete','archived');$('backup-lifecycle-confirm').checked=true");
  await c.eval('submitBackupLifecycle()');assert.equal(c.eval('pendingBackup'),null);assert.equal(c.eval('selectedBackupLifecycle'),null);
  assert.equal(c.elements['backup-lifecycle-panel'].hidden,true);assert.ok(c.elements['backup-message'].textContent.includes(c.eval('backupReasons.'+code)));
  assert.equal(c.calls.filter(x=>x.method==='POST').length,1);
 }
}
const cases={valid_upload_is_framed_and_clears_secret,accepted_upload_lost_reply_only_queries,unknown_import_retry_uses_original_file_and_id,explicit_import_capacity_releases_only_confirmed_absence,logout_aborts_upload_and_discards_old_response,invalid_size_role_and_readonly_refuse_before_upload,delete_requires_concrete_confirmation_and_null_password,active_file_cannot_be_deleted_from_ui,lifecycle_unknown_retry_keeps_id_without_password,moved_file_offers_reconcile_instead_of_restore,missing_archive_and_ambiguous_file_have_distinct_actions,archived_files_keep_download_restore_and_explicit_delete,logout_clears_lifecycle_and_archive_metadata,json_submission_cannot_bypass_file_import,restored_setup_command_quotes_directory_and_never_starts_service,delayed_clipboard_result_cannot_repaint_after_logout,old_wrapper_cleanup_cannot_erase_new_session_passwords,changed_classification_requires_fresh_selection_after_explicit_refusal};
cases[input.case]().then(()=>process.stdout.write('PASS '+input.case+'\n')).catch(e=>{process.stderr.write(String(e.stack||e)+'\n');process.exitCode=1;});
'''


@unittest.skipUnless(shutil.which('node'), 'Node is required for shipped lifecycle UI tests.')
class AuditBackupLifecycleUITests(unittest.TestCase):
    def run_case(self, name):
        source = audit_ui.PAGE.split('<script nonce="__NONCE__">', 1)[1].split('const restoring=', 1)[0]
        completed = subprocess.run([shutil.which('node'), '-e', HARNESS], input=json.dumps({'source':source,'case':name}), capture_output=True, text=True, timeout=15)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertEqual(completed.stdout.strip(), 'PASS ' + name)

    def test_file_upload_has_bounded_prefix_exact_metadata_and_original_bytes(self): self.run_case('valid_upload_is_framed_and_clears_secret')
    def test_accepted_import_with_lost_reply_queries_without_reupload(self): self.run_case('accepted_upload_lost_reply_only_queries')
    def test_explicit_import_retry_reuses_original_file_and_identifier(self): self.run_case('unknown_import_retry_uses_original_file_and_id')
    def test_explicit_capacity_and_absent_receipt_release_selected_file(self): self.run_case('explicit_import_capacity_releases_only_confirmed_absence')
    def test_logout_aborts_upload_and_drops_old_account_result(self): self.run_case('logout_aborts_upload_and_discards_old_response')
    def test_size_customer_and_readonly_barriers_prevent_upload(self): self.run_case('invalid_size_role_and_readonly_refuse_before_upload')
    def test_delete_shows_concrete_scope_and_requires_explicit_confirmation(self): self.run_case('delete_requires_concrete_confirmation_and_null_password')
    def test_active_backup_must_be_archived_before_delete(self): self.run_case('active_file_cannot_be_deleted_from_ui')
    def test_unknown_archive_retry_needs_same_identifier_without_password(self): self.run_case('lifecycle_unknown_retry_keeps_id_without_password')
    def test_moved_registered_file_offers_explicit_reconciliation(self): self.run_case('moved_file_offers_reconcile_instead_of_restore')
    def test_missing_archive_cleanup_is_not_available_for_ambiguous_files(self): self.run_case('missing_archive_and_ambiguous_file_have_distinct_actions')
    def test_archive_keeps_download_restore_and_return_controls(self): self.run_case('archived_files_keep_download_restore_and_explicit_delete')
    def test_logout_removes_lifecycle_and_import_metadata(self): self.run_case('logout_clears_lifecycle_and_archive_metadata')
    def test_json_job_path_does_not_accept_import(self): self.run_case('json_submission_cannot_bypass_file_import')
    def test_generated_restore_setup_command_quotes_paths_without_executing(self): self.run_case('restored_setup_command_quotes_directory_and_never_starts_service')
    def test_old_clipboard_result_cannot_repaint_another_session(self): self.run_case('delayed_clipboard_result_cannot_repaint_after_logout')
    def test_completed_old_wrapper_does_not_clear_new_session_passwords(self): self.run_case('old_wrapper_cleanup_cannot_erase_new_session_passwords')
    def test_stale_classification_rejection_requires_new_selection_not_endless_retry(self): self.run_case('changed_classification_requires_fresh_selection_after_explicit_refusal')


if __name__ == '__main__': unittest.main()
