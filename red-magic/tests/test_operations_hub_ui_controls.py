"""Exercise delivered maintenance JavaScript in a Node DOM harness, not a browser.

These scenarios focus on confirmation, lost responses, session changes, and
durable-history presentation. Actual persistence is tested by the core suite.
"""
import json
import shutil
import subprocess
import unittest

from provisioning import operations_hub_ui as ui
from tests.test_operations_hub_ui import HARNESS


CONTROL_SCENARIOS = r'''
const operationId='edc0be69-876a-4e80-a922-c903e08995c7';
const preview={confirmation_id:'confirm-one',operation_id:operationId,target:'desk',
 action:'service-stop',action_label:'停止当前服务',expires_in:600,
 summary:{target_label:'受管工作区',customer_id:'customer-one',binding_id:'work-one',
 state_directory:'/private/desk',impact:['停止会中断活动任务，请先保存。']}};
const receipt={operation_id:operationId,role:'desk',action:'service-stop',label:'停止当前服务',
 state:'succeeded',message:'已核验所选服务停止。',result:{service:{status:'stopped',active:false}}};
const ready={cards:[{...basic.cards[0],status:'selected',maintenance_ready:true,history_ready:true,
 maintenance_actions:[{id:'service-stop',label:'停止当前服务'},{id:'update-check',label:'立即检查仓库'}]}]};
function controlTransport(overrides){
 return (url,options,calls)=>{
  if(overrides){const result=overrides(url,options,calls);if(result!==undefined)return result;}
  if(url==='/api/overview')return ok(ready);
  if(url==='/api/maintenance/desk')return ok({operations:[]});
  if(url==='/api/maintenance/desk/'+operationId)return ok(receipt);
  if(url==='/api/jobs'&&options.method==='POST'){
   const body=JSON.parse(options.body);
   return ok({job_id:body.operation==='extension_preview'?'preview-one':'apply-one'},202);
  }
  if(url==='/api/jobs/preview-one')return ok({id:'preview-one',state:'complete',result:preview});
  if(url==='/api/job-intents')return ok({job_id:'intent-one'},201);
  if(url==='/api/jobs/apply-one')return ok({id:'apply-one',state:'complete',result:receipt});
  if(url==='/api/maintenance-cancel')return ok({canceled:true});
  if(url==='/api/logout')return ok({status:'logged_out'});
  return fallback(url);
 };
}
const writeCalls=a=>a.calls.filter(c=>c.method==='POST');
const applyCalls=a=>writeCalls(a).filter(c=>c.url==='/api/jobs'&&c.body.operation==='extension_apply');
async function openPreview(a){await a.settle();await a.eval("previewMaintenance('desk','service-stop')");}
function confirm(a){a.elements['maintenance-confirm'].checked=true;a.elements['maintenance-confirm'].onchange();}

async function history_is_read_on_load_and_after_reopen(){
 const transport=controlTransport(url=>url==='/api/maintenance/desk'?ok({operations:[receipt]}):undefined);
 for(let i=0;i<2;i++){
  const a=app(transport);await a.settle();
  assert(a.calls.every(c=>c.method==='GET'));
  assert(a.calls.some(c=>c.url==='/api/maintenance/desk'));
  assert.match(a.elements['maintenance-history'].textContent,/edc0be69/);
  assert.equal(a.eval('pendingMaintenance'),null);
 }
}
async function preview_uses_fixed_arguments_and_never_executes(){
 const a=app(controlTransport());await openPreview(a);
 assert.deepEqual(writeCalls(a).map(c=>c.body),[{operation:'extension_preview',arguments:{target:'desk',action:'service-stop'}}]);
 assert.equal(a.elements['maintenance-preview'].hidden,false);
 assert.match(a.elements['maintenance-summary'].textContent,/中断活动任务/);
 assert.match(a.elements['maintenance-summary'].textContent,/customer-one/);
 assert.equal(a.elements['maintenance-confirm'].checked,false);
 assert.equal(a.elements['maintenance-apply'].disabled,true);
 await a.eval('applyMaintenance()');
 assert.equal(writeCalls(a).length,1);
 assert.match(a.elements.message.textContent,/明确勾选/);
}
async function confirmed_apply_has_only_ticket_id_and_confirmation(){
 const a=app(controlTransport());await openPreview(a);confirm(a);
 assert.equal(a.elements['maintenance-apply'].disabled,false);
 await a.eval('applyMaintenance()');
 assert.deepEqual(writeCalls(a).map(c=>c.body),[
  {operation:'extension_preview',arguments:{target:'desk',action:'service-stop'}},
  {operation:'extension_apply'},
  {operation:'extension_apply',intent_id:'intent-one',arguments:{confirmation_id:'confirm-one',operation_id:operationId,confirmed:true}}
 ]);
 assert(writeCalls(a).every(c=>c.headers['X-CGK-CSRF']==='csrf-token'));
 assert.equal(a.eval('pendingMaintenance'),null);
 assert.equal(a.elements['maintenance-confirm'].checked,false);
 assert.match(a.elements['maintenance-result'].textContent,/已核验完成/);
 assert.match(a.elements['maintenance-result'].textContent,/维护结果不代替真实模型/);
}
async function double_click_during_intent_cannot_duplicate_apply(){
 const pending=deferred();
 const a=app(controlTransport(url=>url==='/api/job-intents'?pending.promise:undefined));
 await openPreview(a);confirm(a);
 const first=a.eval('applyMaintenance()');await tick();
 await a.eval('applyMaintenance()');await a.eval("previewMaintenance('desk','update-check')");
 assert.equal(writeCalls(a).filter(c=>c.url==='/api/job-intents').length,1);
 assert.equal(applyCalls(a).length,0);
 pending.resolve(ok({job_id:'intent-one'}));await first;
 assert.equal(applyCalls(a).length,1);
 await a.eval('applyMaintenance()');assert.equal(applyCalls(a).length,1);
}
async function lost_execution_reply_only_queries_original(){
 const a=app(controlTransport((url,options)=>{
  if(url==='/api/jobs'&&options.method==='POST'&&JSON.parse(options.body).operation==='extension_apply')throw new Error('reply lost');
  if(url==='/api/maintenance/desk')return ok({operations:[{...receipt,state:'unknown',message:'执行结果需核对。'}]});
  if(url==='/api/maintenance/desk/'+operationId)return ok({...receipt,state:'unknown'});
 }));
 await openPreview(a);confirm(a);await a.eval('applyMaintenance()');
 assert.equal(applyCalls(a).length,1);
 assert.match(a.elements.message.textContent,/不会自动重新提交/);
 assert.match(a.elements['maintenance-result'].textContent,/edc0be69/);
 const query=a.elements['maintenance-result'].children.find(c=>c.tagName==='button');assert(query);
 await query.onclick();await a.eval('refreshMaintenance()');await a.eval('refreshJobs()');await a.eval('applyMaintenance()');
 assert.equal(applyCalls(a).length,1);
 assert(a.calls.some(c=>c.method==='GET'&&c.url==='/api/maintenance/desk/'+operationId));
 assert.match(a.elements['maintenance-result'].textContent,/结果未知，需核对/);
}
async function lost_or_rejected_intent_does_not_send_execution(){
 for(const response of ['lost','rejected']){
  const a=app(controlTransport(url=>{if(url==='/api/job-intents'){
   if(response==='lost')throw new Error('intent reply lost');
   return ok({error:{reason:'confirmation_expired',message:'确认已过期。'}},409);
  }}));
  await openPreview(a);confirm(a);await a.eval('applyMaintenance()');
  assert.equal(applyCalls(a).length,0);
  assert.match(a.elements.message.textContent,/维护执行尚未提交/);
  assert.equal(a.eval('pendingMaintenance'),null);
 }
}
async function cancel_revokes_ticket_without_execution(){
 const a=app(controlTransport());await openPreview(a);confirm(a);await a.eval('cancelMaintenance()');
 assert.deepEqual(writeCalls(a).at(-1),{
  ...writeCalls(a).at(-1),url:'/api/maintenance-cancel',body:{confirmation_id:'confirm-one'}
 });
 assert.equal(a.eval('pendingMaintenance'),null);
 assert.equal(a.elements['maintenance-preview'].hidden,true);
 await a.eval('applyMaintenance()');assert.equal(applyCalls(a).length,0);
 assert.equal(writeCalls(a).filter(c=>c.url==='/api/job-intents').length,0);
}
async function lost_cancel_reply_does_not_claim_server_ticket_revoked(){
 const a=app(controlTransport(url=>{if(url==='/api/maintenance-cancel')throw new Error('cancel reply lost');}));
 await openPreview(a);await a.eval('cancelMaintenance()');
 assert.match(a.elements.message.textContent,/服务器撤销结果尚未确认/);
 assert.equal(a.eval('pendingMaintenance'),null);
 assert.equal(applyCalls(a).length,0);
}
async function historical_preview_cannot_restore_confirmation(){
 const a=app(controlTransport());await openPreview(a);await a.eval('cancelMaintenance()');
 const before=writeCalls(a).length;await a.eval("showJob('preview-one')");
 assert.equal(writeCalls(a).length,before);
 assert.equal(a.eval('pendingMaintenance'),null);
 assert.equal(a.elements['maintenance-preview'].hidden,true);
 assert.match(a.elements.message.textContent,/历史预览/);
}
async function logout_discards_late_preview_and_confirmation(){
 const pending=deferred();
 const a=app(controlTransport(url=>url==='/api/jobs/preview-one'?pending.promise:undefined));
 await a.settle();const first=a.eval("previewMaintenance('desk','service-stop')");await tick();
 await a.eval('logout()');pending.resolve(ok({state:'complete',result:preview}));await first;
 assert.equal(a.eval('pendingMaintenance'),null);
 assert.equal(a.elements['maintenance-summary'].textContent,'');
 assert.equal(a.elements['maintenance-preview'].hidden,true);
 assert.equal(a.elements['maintenance-history'].textContent,'');
 assert.equal(applyCalls(a).length,0);
}
async function expiry_during_intent_stops_before_execute(){
 const a=app(controlTransport(url=>url==='/api/job-intents'?fail(401):undefined));
 await openPreview(a);confirm(a);await a.eval('applyMaintenance()');
 assert.equal(applyCalls(a).length,0);
 assert.equal(a.eval('csrf'),'');assert.equal(a.eval('pendingMaintenance'),null);
 assert.equal(a.elements.workspace.hidden,true);
 assert.equal(a.elements['maintenance-summary'].textContent,'');
}
async function executor_complete_does_not_override_partial_or_unknown(){
 for(const state of ['partial','failed','unknown']){
  const a=app(controlTransport(url=>url==='/api/jobs/apply-one'?ok({state:'complete',result:{...receipt,state,
    result:{service:{status:'running',active:true,runtime_verified:true},health:{application_ready_verified:false,message:'本机应用尚未准备。'}}}}):undefined));
  await openPreview(a);confirm(a);await a.eval('applyMaintenance()');
  const text=a.elements['maintenance-result'].textContent;
  assert(!text.includes('已核验完成'));
  assert.match(text,/本机应用连接：尚未通过/);
  assert.match(text,/进程正在运行：是/);
  assert.match(text,/页面不会自动重新执行/);
 }
}
async function upgraded_metadata_keeps_history_but_disables_write_controls(){
 const a=app(controlTransport(url=>{
  if(url==='/api/overview')return ok({cards:[{...ready.cards[0],maintenance_ready:false,history_ready:true,maintenance_actions:[]}]});
  if(url==='/api/maintenance/desk')return ok({operations:[receipt]});
 }));
 await a.settle();
 assert(a.calls.some(c=>c.url==='/api/maintenance/desk'));
 assert.match(a.elements['maintenance-history'].textContent,/edc0be69/);
 assert(!a.elements.cards.textContent.includes('日常维护'));
 assert(a.calls.every(c=>c.method==='GET'));
}
async function late_history_cannot_reappear_after_logout(){
 const pending=deferred();let histories=0;
 const a=app(controlTransport(url=>url==='/api/maintenance/desk'&&++histories===2?pending.promise:undefined));
 await a.settle();const read=a.eval('refreshMaintenance()');await tick();await a.eval('logout()');
 pending.resolve(ok({operations:[{...receipt,message:'PRIVATE LATE RECEIPT'}]}));await read;
 assert.equal(a.elements['maintenance-history'].textContent,'');
 assert.equal(a.elements['maintenance-result'].textContent,'');
 assert.equal(a.elements.workspace.hidden,true);
}
async function next_preview_resets_checkbox_and_revokes_previous_ticket(){
 const a=app(controlTransport());await openPreview(a);confirm(a);
 await a.eval("previewMaintenance('desk','update-check')");
 assert.deepEqual(writeCalls(a).map(c=>[c.url,c.body]),[
  ['/api/jobs',{operation:'extension_preview',arguments:{target:'desk',action:'service-stop'}}],
  ['/api/maintenance-cancel',{confirmation_id:'confirm-one'}],
  ['/api/jobs',{operation:'extension_preview',arguments:{target:'desk',action:'update-check'}}]
 ]);
 assert.equal(a.elements['maintenance-confirm'].checked,false);
 assert.equal(a.elements['maintenance-apply'].disabled,true);
 assert.equal(applyCalls(a).length,0);
}
async function preview_and_receipt_text_are_never_html(){
 const injected='<img src=x onerror=evil()>';
 const a=app(controlTransport(url=>{
  if(url==='/api/jobs/preview-one')return ok({state:'complete',result:{...preview,summary:{...preview.summary,impact:[injected]}}});
  if(url==='/api/jobs/apply-one')return ok({state:'complete',result:{...receipt,message:injected}});
 }));
 await openPreview(a);assert(a.elements['maintenance-summary'].textContent.includes(injected));
 confirm(a);await a.eval('applyMaintenance()');
 assert(a.elements['maintenance-result'].textContent.includes(injected));
 assert.equal(applyCalls(a).length,1);
}
const scenarios={history_is_read_on_load_and_after_reopen,preview_uses_fixed_arguments_and_never_executes,
 confirmed_apply_has_only_ticket_id_and_confirmation,double_click_during_intent_cannot_duplicate_apply,
 lost_execution_reply_only_queries_original,lost_or_rejected_intent_does_not_send_execution,
 cancel_revokes_ticket_without_execution,lost_cancel_reply_does_not_claim_server_ticket_revoked,
 historical_preview_cannot_restore_confirmation,logout_discards_late_preview_and_confirmation,
 expiry_during_intent_stops_before_execute,executor_complete_does_not_override_partial_or_unknown,
 upgraded_metadata_keeps_history_but_disables_write_controls,late_history_cannot_reappear_after_logout,
 next_preview_resets_checkbox_and_revokes_previous_ticket,preview_and_receipt_text_are_never_html};
scenarios[input.scenario]().then(()=>process.stdout.write('passed\n')).catch(e=>{console.error(e);process.exitCode=1;});
'''


@unittest.skipUnless(shutil.which("node"), "Node.js is required to execute delivered maintenance UI")
class OperationsHubUIControlTests(unittest.TestCase):
    def run_case(self, scenario):
        source = ui.render("fixture_nonce_1234567890").split('<script nonce="fixture_nonce_1234567890">', 1)[1].split("</script>", 1)[0]
        harness = HARNESS.split("const scenarios=", 1)[0] + CONTROL_SCENARIOS
        result = subprocess.run([shutil.which("node"), "-e", harness],
                                input=json.dumps({"source": source, "scenario": scenario}),
                                text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr[-5000:])

    def test_load_and_reopen_read_persistent_history_without_post(self):
        self.run_case("history_is_read_on_load_and_after_reopen")

    def test_preview_requires_explicit_checkbox_and_never_executes(self):
        self.run_case("preview_uses_fixed_arguments_and_never_executes")

    def test_confirmed_apply_transmits_only_server_ticket_and_stable_id(self):
        self.run_case("confirmed_apply_has_only_ticket_id_and_confirmation")

    def test_double_click_while_intent_pending_cannot_replay(self):
        self.run_case("double_click_during_intent_cannot_duplicate_apply")

    def test_lost_execution_response_preserves_id_and_only_queries(self):
        self.run_case("lost_execution_reply_only_queries_original")

    def test_lost_or_rejected_intent_cannot_send_execution(self):
        self.run_case("lost_or_rejected_intent_does_not_send_execution")

    def test_cancel_revokes_server_ticket_without_execution(self):
        self.run_case("cancel_revokes_ticket_without_execution")

    def test_lost_cancel_response_does_not_claim_server_revocation(self):
        self.run_case("lost_cancel_reply_does_not_claim_server_ticket_revoked")

    def test_historical_preview_cannot_restore_confirmation(self):
        self.run_case("historical_preview_cannot_restore_confirmation")

    def test_logout_drops_late_preview_and_confirmation(self):
        self.run_case("logout_discards_late_preview_and_confirmation")

    def test_session_expiry_at_intent_prevents_execution(self):
        self.run_case("expiry_during_intent_stops_before_execute")

    def test_worker_completion_does_not_overstate_maintenance_result(self):
        self.run_case("executor_complete_does_not_override_partial_or_unknown")

    def test_changed_software_metadata_keeps_readonly_history_available(self):
        self.run_case("upgraded_metadata_keeps_history_but_disables_write_controls")

    def test_late_history_does_not_restore_private_data_after_logout(self):
        self.run_case("late_history_cannot_reappear_after_logout")

    def test_next_preview_revokes_previous_ticket_and_clears_checkbox(self):
        self.run_case("next_preview_resets_checkbox_and_revokes_previous_ticket")

    def test_preview_and_receipt_untrusted_text_cannot_become_html(self):
        self.run_case("preview_and_receipt_text_are_never_html")


if __name__ == "__main__":
    unittest.main()
