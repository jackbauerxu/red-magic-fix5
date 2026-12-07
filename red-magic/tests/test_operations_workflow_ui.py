"""Execute the fully rendered workflow JavaScript in an attached-DOM harness.

This covers asynchronous input/session behavior, not a visual browser or native
GUI acceptance claim. Dynamic fields really detach in this fixture so an old
upload cannot accidentally read a replacement form through a stale element ID.
"""
import json
import re
import shutil
import subprocess
import unittest

from provisioning import operations_hub_ui as ui
from tests.test_operations_hub_ui import HARNESS


DOM = r'''
 class Element{
  constructor(tag='div'){Object.assign(this,{tagName:tag,children:[],className:'',hidden:false,disabled:false,checked:false,_text:'',_value:undefined,_id:'',connected:false,files:[]});}
  set id(value){this._id=value;elements[value]=this;}
  get id(){return this._id;}
  connect(value){this.connected=value;for(const child of this.children)if(child instanceof Element)child.connect(value);}
  set textContent(value){this._text=String(value);for(const child of this.children)if(child instanceof Element)child.connect(false);this.children=[];if(this.tagName==='select')this._value=undefined;}
  get textContent(){return this._text+this.children.map(c=>c.textContent??String(c)).join('');}
  set innerHTML(value){throw new Error('dynamic innerHTML is forbidden');}
  set value(value){this._value=String(value);if(this.type==='file'&&value==='')this.files=[];}
  get value(){return this._value??(this.tagName==='select'?this.children[0]?.value:'')??'';}
  append(...items){for(const item of items){this.children.push(item);if(item instanceof Element)item.connect(this.connected);}}
 }
 for(const [id,tag] of Object.entries(input.nodes)){const element=new Element(tag);element.id=id;element.connect(true);}
 const document={getElementById:id=>elements[id]?.connected?elements[id]:null,createElement:tag=>new Element(tag)};
'''


SCENARIOS = r'''
const operationId='edc0be69-876a-4e80-a922-c903e08995c7';
const privateValue='SYNTHETIC-PRIVATE-UPLOAD-12345',apiKey='SYNTHETIC-PRIVATE-KEY-12345';
const documentText=JSON.stringify({connection:{value:privateValue}});
const catalog=[
 {id:'desk-prepare',label:'安装受管工作区',category:'安装',impact:'保存明确客户的私有配置',fields:[
  {name:'connection',label:'客户连接文件',type:'private_json',required:true},
  {name:'api_key',label:'客户密钥',type:'api_key',required:true},
  {name:'port',label:'端口',type:'port',required:true,default:17877}]},
 {id:'offsite-configure',label:'配置异地备份',category:'设置',impact:'保存明确异地目标',fields:[
  {name:'offsite_config',label:'异地设置文件',type:'private_json',required:true}]},
 {id:'audit-status',label:'查看服务器状态',category:'设置',impact:'读取所选安装',fields:[]}
];
const preview={confirmation_id:'confirm-one',operation_id:operationId,target:'workflow',action:'desk-prepare',action_label:'安装受管工作区',expires_in:600,
 summary:{directory:'/private/desk',impact:'保存明确客户的私有配置',inputs:[{label:'客户连接文件',value:'已提供，执行后清除临时副本'}]}};
const receipt={operation_id:operationId,target:'desk',workflow:'desk-prepare',label:'安装受管工作区',state:'succeeded',message:'本地夹具操作完成',automatic_replay:false};
const event={preventDefault(){}};
function transport(override){return (url,options,calls)=>{
 if(override){const value=override(url,options,calls);if(value!==undefined)return value;}
 if(url==='/api/workflows')return ok({enabled:true,workflows:catalog,target_directories:{audit:'/private/audit',desk:'/private/desk'}});
 if(url==='/api/workflows/history')return ok({operations:[]});
 if(url==='/api/workflows/'+operationId)return ok(receipt);
 if(url==='/api/jobs'&&options.method==='POST')return ok({job_id:JSON.parse(options.body).operation==='extension_preview'?'preview-one':'apply-one'},202);
 if(url==='/api/jobs/preview-one')return ok({state:'complete',result:preview});
 if(url==='/api/jobs/apply-one')return ok({state:'complete',result:receipt});
 if(url==='/api/job-intents')return ok({job_id:'intent-one'},201);
 if(url==='/api/maintenance-cancel')return ok({canceled:true});
 if(url==='/api/selection')return ok({saved:true,old_previews_revoked:true});
 if(url==='/api/logout')return ok({status:'logged_out'});
 return fallback(url);
};}
const posts=a=>a.calls.filter(c=>c.method==='POST');
const previews=a=>posts(a).filter(c=>c.url==='/api/jobs'&&c.body.operation==='extension_preview');
const executions=a=>posts(a).filter(c=>c.url==='/api/jobs'&&c.body.operation==='extension_apply');
async function open(a,id='desk-prepare'){
 await a.settle();await a.eval('openWorkflows()');
 const item=catalog.find(value=>value.id===id);a.elements['workflow-category'].value=item.category;
 a.eval('renderWorkflowChoices()');a.elements['workflow-action'].value=id;a.eval('renderWorkflowFields()');
}
function upload(a,name='connection',read=()=>Promise.resolve(documentText)){
 const element=a.elements['workflow-input-'+name];element.value='C:\\fakepath\\configuration.json';element.files=[{size:documentText.length,text:read}];
 if(a.elements['workflow-input-api_key']?.connected)a.elements['workflow-input-api_key'].value=apiKey;
}
function confirm(a){a.elements['maintenance-confirm'].checked=true;a.elements['maintenance-confirm'].onchange();}

async function opening_catalog_and_history_only_reads(){
 const a=app(transport());await open(a);await a.eval('refreshWorkflowHistory()');
 assert(a.calls.every(call=>call.method==='GET'));
 assert(a.calls.some(call=>call.url==='/api/workflows'));
 assert(a.calls.some(call=>call.url==='/api/workflows/history'));
 assert.equal(a.elements['workflow-input-connection'].type,'file');
 assert.equal(a.elements['workflow-input-api_key'].type,'password');
 assert.equal(a.elements['workflow-input-connection'].autocomplete,'off');
 assert.equal(a.eval('pendingMaintenance'),null);
}
async function uploaded_file_is_sent_once_and_secret_fields_cleared(){
 const a=app(transport());await open(a);upload(a);
 await a.eval('previewWorkflow({preventDefault(){}})');
 assert.equal(previews(a).length,1);
 assert.deepEqual(previews(a)[0].body,{operation:'extension_preview',arguments:{target:'workflow',action:'desk-prepare',values:{connection:documentText,api_key:apiKey,port:17877}}});
 assert.equal(previews(a)[0].headers['X-CGK-CSRF'],'csrf-token');
 assert.equal(a.elements['workflow-input-connection'].files.length,0);
 assert.equal(a.elements['workflow-input-api_key'].value,'');
 assert(!a.elements['maintenance-summary'].textContent.includes(privateValue));
 assert(!a.elements['maintenance-summary'].textContent.includes(apiKey));
 assert.equal(a.elements['maintenance-confirm'].checked,false);
 assert.equal(executions(a).length,0);
}
async function logout_while_file_reads_prevents_late_post_and_form_resurrection(){
 const pending=deferred();const a=app(transport());await open(a);upload(a,'connection',()=>pending.promise);
 const started=a.eval('previewWorkflow({preventDefault(){}})');await tick();
 await a.eval('logout()');pending.resolve(documentText);await started;
 assert.equal(previews(a).length,0);assert.equal(a.eval('pendingMaintenance'),null);
 assert.equal(a.elements['workflow-fields'].textContent,'');assert.equal(a.elements['workflow-content'].hidden,true);
 assert.equal(a.eval("byId('workflow-input-connection')"),null);
 assert.equal(a.elements['maintenance-summary'].textContent,'');assert.equal(a.elements.workspace.hidden,true);
}
async function pagehide_while_file_reads_prevents_late_post(){
 const pending=deferred();const a=app(transport());await open(a);upload(a,'connection',()=>pending.promise);
 const started=a.eval('previewWorkflow({preventDefault(){}})');await tick();a.events.pagehide();
 pending.resolve(documentText);await started;
 assert.equal(previews(a).length,0);assert.equal(a.eval('csrf'),'');assert.equal(a.elements['workflow-fields'].textContent,'');
 assert.equal(a.timers.size,0);
}
async function late_preview_response_cannot_restore_old_session_inputs(){
 const pending=deferred();const a=app(transport((url,options)=>url==='/api/jobs'&&options.method==='POST'?pending.promise:undefined));
 await open(a);upload(a);const started=a.eval('previewWorkflow({preventDefault(){}})');await tick();
 assert.equal(previews(a).length,1);await a.eval('logout()');pending.resolve(ok({job_id:'preview-one'},202));await started;
 assert.equal(a.eval('pendingMaintenance'),null);assert.equal(a.elements['workflow-fields'].textContent,'');
 assert.equal(a.elements['maintenance-summary'].textContent,'');assert.equal(a.elements.workspace.hidden,true);
 assert.equal(executions(a).length,0);
}
async function switching_action_during_file_read_cancels_old_input(){
 const pending=deferred();const a=app(transport());await open(a,'offsite-configure');upload(a,'offsite_config',()=>pending.promise);
 const started=a.eval('previewWorkflow({preventDefault(){}})');await tick();
 a.elements['workflow-action'].value='audit-status';a.elements['workflow-action'].onchange();
 pending.resolve(documentText);await started;
 assert.equal(previews(a).length,0,'changing the operation must invalidate a pending file read');
 assert.equal(a.eval('pendingMaintenance'),null);
}
async function reset_session_reenables_form_controls_after_pending_requests(){
 for(const kind of ['preview','selection']){
  const pending=deferred();const a=app(transport((url,options)=>{
   if(kind==='preview'&&url==='/api/jobs'&&options.method==='POST')return pending.promise;
   if(kind==='selection'&&url==='/api/selection')return pending.promise;
  }));
  await open(a);let started;
  if(kind==='preview'){upload(a);started=a.eval('previewWorkflow({preventDefault(){}})');}
  else{a.elements['workflow-selection-confirm'].checked=true;started=a.eval('saveWorkflowSelection({preventDefault(){}})');}
  await tick();await a.eval('logout()');pending.resolve(ok(kind==='preview'?{job_id:'preview-one'}:{saved:true}));await started;
  assert.equal(a.elements['workflow-preview'].disabled,false,'old preview request must not leave next session disabled');
  assert.equal(a.elements['workflow-selection-save'].disabled,false,'old scope request must not leave next session disabled');
 }
}
async function scope_change_is_confirmed_and_revokes_visible_old_preview(){
 const a=app(transport());await open(a);upload(a);await a.eval('previewWorkflow({preventDefault(){}})');confirm(a);
 await a.eval('saveWorkflowSelection({preventDefault(){}})');assert.equal(posts(a).filter(c=>c.url==='/api/selection').length,0);
 a.elements['workflow-scope-audit'].value='relative-path';a.elements['workflow-selection-confirm'].checked=true;
 await a.eval('saveWorkflowSelection({preventDefault(){}})');assert.equal(posts(a).filter(c=>c.url==='/api/selection').length,0);
 a.elements['workflow-scope-audit'].value='/private/new-audit';a.elements['workflow-scope-desk'].value='';
 await a.eval('saveWorkflowSelection({preventDefault(){}})');
 const writes=posts(a).filter(c=>c.url==='/api/selection');assert.equal(writes.length,1);
 assert.deepEqual(writes[0].body,{targets:{audit_state:'/private/new-audit'},confirmed:true});
 assert.equal(a.eval('pendingMaintenance'),null);assert.equal(a.elements['maintenance-confirm'].checked,false);
 assert.equal(executions(a).length,0);
}
async function lost_execution_response_only_queries_workflow_identifier(){
 const a=app(transport((url,options)=>{
  if(url==='/api/jobs'&&options.method==='POST'&&JSON.parse(options.body).operation==='extension_apply')throw new Error('lost body');
 }));
 await open(a);upload(a);await a.eval('previewWorkflow({preventDefault(){}})');confirm(a);await a.eval('applyMaintenance()');
 assert.equal(executions(a).length,1);assert.equal(a.eval('pendingMaintenance'),null);
 const query=a.elements['maintenance-result'].children.find(child=>child.tagName==='button');assert(query);
 await query.onclick();await a.eval('refreshWorkflowHistory()');
 assert(a.calls.some(c=>c.method==='GET'&&c.url==='/api/workflows/'+operationId));
 assert.equal(executions(a).length,1);
 const body=executions(a)[0].body;assert.equal(body.arguments.operation_id,operationId);
 assert(!JSON.stringify(body).includes(privateValue));assert(!JSON.stringify(body).includes(apiKey));
}
async function history_is_text_and_cannot_reactivate_confirmation(){
 const injected='<img src=x onerror=evil()>';
 const a=app(transport(url=>url==='/api/workflows/history'?ok({operations:[{...receipt,label:injected}]}):undefined));
 await open(a);await a.eval('refreshWorkflowHistory()');
 assert(a.elements['workflow-history'].textContent.includes(injected));
 const row=a.elements['workflow-history'].children[0],query=row.children.find(child=>child.tagName==='button');assert(query);
 await query.onclick();assert.equal(a.eval('pendingMaintenance'),null);assert.equal(posts(a).length,0);
}
const scenarios={opening_catalog_and_history_only_reads,uploaded_file_is_sent_once_and_secret_fields_cleared,
 logout_while_file_reads_prevents_late_post_and_form_resurrection,pagehide_while_file_reads_prevents_late_post,
 late_preview_response_cannot_restore_old_session_inputs,switching_action_during_file_read_cancels_old_input,
 reset_session_reenables_form_controls_after_pending_requests,scope_change_is_confirmed_and_revokes_visible_old_preview,
 lost_execution_response_only_queries_workflow_identifier,history_is_text_and_cannot_reactivate_confirmation};
scenarios[input.scenario]().then(()=>process.stdout.write('passed\n')).catch(e=>{console.error(e);process.exitCode=1;});
'''


@unittest.skipUnless(shutil.which("node"), "Node.js is required to execute delivered workflow JavaScript")
class OperationsWorkflowUITests(unittest.TestCase):
    def run_case(self, scenario):
        nonce = "workflow-test-nonce-00001"
        page = ui.render(nonce)
        source = page.split('<script nonce="' + nonce + '">', 1)[1].split("</script>", 1)[0]
        base = HARNESS.split("async function initial_reads_only()", 1)[0]
        begin, end = base.index(" class Element{"), base.index(" const context=")
        harness = base[:begin] + DOM + base[end:] + SCENARIOS
        nodes = {identifier: tag for tag, identifier in re.findall(r'<([a-z]+)\b[^>]*\bid="([^"]+)"', page)}
        result = subprocess.run([shutil.which("node"), "-e", harness],
            input=json.dumps({"source": source, "scenario": scenario, "nodes": nodes}),
            text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr[-5000:])

    def test_catalog_and_history_open_without_mutations(self):
        self.run_case("opening_catalog_and_history_only_reads")

    def test_file_and_password_are_submitted_once_then_removed(self):
        self.run_case("uploaded_file_is_sent_once_and_secret_fields_cleared")

    def test_logout_during_async_file_read_never_sends_old_input(self):
        self.run_case("logout_while_file_reads_prevents_late_post_and_form_resurrection")

    def test_pagehide_during_async_file_read_never_sends_old_input(self):
        self.run_case("pagehide_while_file_reads_prevents_late_post")

    def test_late_accepted_preview_after_logout_cannot_restore_fields(self):
        self.run_case("late_preview_response_cannot_restore_old_session_inputs")

    def test_changing_action_during_async_file_read_invalidates_old_input(self):
        self.run_case("switching_action_during_file_read_cancels_old_input")

    def test_logout_resets_disabled_preview_and_selection_buttons(self):
        self.run_case("reset_session_reenables_form_controls_after_pending_requests")

    def test_scope_switch_requires_confirmation_and_clears_old_preview(self):
        self.run_case("scope_change_is_confirmed_and_revokes_visible_old_preview")

    def test_lost_execution_reply_only_queries_original_workflow_id(self):
        self.run_case("lost_execution_response_only_queries_workflow_identifier")

    def test_history_labels_remain_text_and_cannot_restore_ticket(self):
        self.run_case("history_is_text_and_cannot_reactivate_confirmation")


if __name__ == "__main__":
    unittest.main()
