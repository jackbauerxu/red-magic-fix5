"""Execute delivered transcript UI JavaScript with hostile text and late replies.

This suite tests UI state and request boundaries, not browser layout. The real
Electron/Chromium acceptance is opt-in and separately labelled.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest

from provisioning import audit_ui


HARNESS = r'''
const assert=require('node:assert/strict'),vm=require('node:vm'),fs=require('node:fs');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const response=(data,status=200)=>({ok:status>=200&&status<300,status,json:async()=>({ok:status>=200&&status<300,result:data,error:{message:'测试失败',code:'invalid_request'}})});
const policy={schema:1,engine:'deterministic-local-rules-v1',revision:1,policy_sha256:'a'.repeat(64),settings:{schema:1,enabled:true,credential_action:'alert',rules:[]}};
const entry=(extra={})=>({id:1,entry_id:'b'.repeat(64),customer_id:'alice',session_id:'session-1',run_id:'c'.repeat(64),sequence:1,kind:'text.delta',recorded_at:1795300000,payload_sha256:'d'.repeat(64),payload_json:JSON.stringify({type:'text.delta',text:'<img src=x onerror=globalThis.executed=true>\n$(touch file)'}),redacted:true,review:{enabled:true,outcome:'clear',policy_revision:1},...extra});
const selection={customer_id:'alice',session_id:'session-1'};
function app(transport=async()=>{throw new Error('unexpected HTTP');}){
 const elements={},calls=[];
 class Element{
  constructor(tag='div'){Object.assign(this,{tagName:tag,children:[],className:'',hidden:false,disabled:false,value:'',dataset:{},checked:false,open:false,_text:''});}
  set innerHTML(_){throw new Error('unsafe innerHTML sink');}
  set textContent(value){this._text=String(value);this.children=[];}
  get textContent(){return this._text+this.children.map(c=>c.textContent??String(c)).join('');}
  get firstChild(){return this.children[0]||null;}
  append(...nodes){for(const node of nodes){node.parentNode=this;this.children.push(node);}}
  removeChild(node){this.children.splice(this.children.indexOf(node),1);node.parentNode=null;}
  close(){this.open=false;}showModal(){this.open=true;}
 }
 const document={hidden:false,getElementById:id=>elements[id]||(elements[id]=new Element()),createElement:tag=>new Element(tag)};
 const context=vm.createContext({document,Node:Element,Date,Promise,JSON,Object,Number,Error,URL,AbortController,
  setTimeout,clearTimeout,setInterval:()=>1,clearInterval:()=>{},crypto:{randomUUID:()=> '01234567-89ab-4cde-8123-456789abcdef'},
  window:{confirm:()=>true},location:{origin:'http://127.0.0.1:17645'},
  fetch:async(path,options)=>{calls.push({path,method:options.method,headers:{...options.headers},body:options.body?JSON.parse(options.body):null});return transport(path,options,calls);}});
 vm.runInContext(input.source,context);vm.runInContext("csrf='fixture-csrf';me={role:'admin'};",context);
 return{context,elements,calls,eval:source=>vm.runInContext(source,context)};
}
function descendants(node){return[node,...node.children.flatMap(descendants)];}
function set(client,name,value){client.context.fixture=value;return client.eval(name+'=fixture');}
async function honest_status_and_literal_text(){
 const client=app();client.context.status={entries:0,sessions:0,complete_runs:0,open_runs:0,incomplete_runs:0,review_alerts:0,review_blocks:0,automatic_external_review:false,central:{configured_origin:'http://127.0.0.1:1234',service_status:'running',public_origin_configured:false,installation_registered:false}};
 client.eval('renderTranscriptStatus(status)');
 assert.match(client.elements['transcript-center-address'].textContent,/1234/);
 assert.match(client.elements['transcript-center-state'].textContent,/远程入口未配置/);
 assert.match(client.elements['transcript-capture-state'].textContent,/尚未确认/);
 assert.match(client.elements['transcript-delivery-state'].textContent,/未回传内容尚未纳入/);
 assert.match(client.elements['transcript-review-state'].textContent,/不向外部/);
 client.context.rows=[entry()];client.context.selected=selection;
 client.eval('renderTranscriptEntries(rows,selected,0)');
 const box=client.elements['transcript-entries'];assert.match(box.textContent,/<img src=x/);assert.match(box.textContent,/\$\(touch/);
 assert.equal(descendants(box).filter(n=>n.tagName==='img'||n.tagName==='script').length,0);assert.equal(client.context.executed,undefined);assert.equal(client.calls.length,0);
}
async function bodies_require_explicit_selection_and_original_click(){
 const client=app(async(path)=>{
  if(path.startsWith('/api/transcripts/sessions?'))return response({items:[{...selection,entry_count:1}],next_cursor:null});
  if(path.startsWith('/api/transcripts/sessions/session-1?'))return response({items:[entry()],runs:[],next_cursor:null});
  if(path.startsWith('/api/transcripts/entries/'))return response({...entry(),payload_json:'{"text":"ORIGINAL-SECRET"}',redacted:false});
  throw new Error(path);
 });
 await client.eval('loadTranscriptSessions(true)');assert.equal(client.calls.length,1);assert.ok(!client.elements['transcript-entries']);
 const view=descendants(client.elements['transcript-sessions']).find(n=>n.tagName==='button');await view.onclick();
 assert.equal(client.calls.length,2);assert.equal(client.elements['transcript-dialog'].open,true);
 assert.ok(!client.calls.some(call=>call.path.includes('/entries/')));
 const raw=descendants(client.elements['transcript-entries']).find(n=>n.tagName==='button');await raw.onclick();
 assert.equal(client.calls.length,3);assert.match(client.calls[2].path,/include_content=1/);assert.match(client.elements['transcript-entries'].textContent,/ORIGINAL-SECRET/);
 client.eval("$('transcript-dialog').close();closeTranscriptSession()");assert.equal(client.elements['transcript-entries'].textContent,'');
}
async function pagination_keeps_customer_scope_and_does_not_merge_runs(){
 const client=app(async(path)=>response({items:[],runs:[],next_cursor:91}));
 set(client,'transcriptSelection',selection);
 await client.eval('loadTranscriptEntries(true)');await client.eval('loadTranscriptEntries(false)');
 assert.match(client.calls[0].path,/customer_id=alice/);assert.ok(!client.calls[0].path.includes('cursor='));assert.match(client.calls[1].path,/cursor=91/);
 assert.equal(client.calls.filter(row=>row.method==='POST').length,0);
}
async function logout_discards_late_content_and_clears_raw_display(){
 let reply;const client=app(async()=>new Promise(resolve=>reply=resolve));set(client,'transcriptSelection',selection);
 const pending=client.eval('loadTranscriptEntries(true)');client.eval("showLogin();me={role:'customer',customer_id:'bob'}");
 reply(response({items:[entry()],runs:[],next_cursor:null}));await pending;
 assert.equal(client.elements['transcript-entries'].textContent,'');assert.equal(client.eval('transcriptSelection'),null);assert.equal(client.elements['transcript-dialog'].open,false);
}
async function logout_discards_late_original_read(){
 let reply;const client=app(async()=>new Promise(resolve=>reply=resolve));client.context.selected=selection;client.context.rows=[entry()];
 client.eval('transcriptSelection=selected;renderTranscriptEntries(rows,selected,transcriptGeneration)');
 const raw=descendants(client.elements['transcript-entries']).find(n=>n.tagName==='button');const pending=raw.onclick();
 client.eval('showLogin()');reply(response({...entry(),payload_json:'PRIVATE-LATE-ORIGINAL'}));await pending;
 assert.equal(client.elements['transcript-entries'].textContent,'');assert.ok(!descendants(raw.parentNode).some(n=>n.textContent.includes('PRIVATE-LATE-ORIGINAL')));
}
async function disabled_review_and_fragments_are_not_reported_complete(){
 const client=app();client.context.selected=selection;client.context.rows=[entry({kind:'transcript.part',payload_json:JSON.stringify({type:'transcript.part',source_kind:'text.delta',part:1,parts:3,text:'partial'}),review:{enabled:false,outcome:'clear',policy_revision:2}})];
 client.eval('renderTranscriptEntries(rows,selected,0)');const text=client.elements['transcript-entries'].textContent;
 assert.match(text,/检查未启用/);assert.match(text,/分片 1 \/ 3/);assert.match(text,/不是完整原事件/);
 assert.ok(!text.includes('未命中当前规则'));
}
async function risk_association_does_not_claim_forwarding(){
 const client=app();client.context.risk={granted_tasks:3,granted_sessions:2,currently_executing_in_window:1,window_start:1,window_end:2,related_alerts:[{id:4,rule:'suspected_credential_relay',status:'open',evidence:{text:'<script>evil()</script>'}}],proves_forwarding_or_resale:false};
 client.eval('renderTranscriptRelated(undefined,risk)');
 assert.match(client.elements['transcript-risk-context'].textContent,/不证明因果/);assert.match(client.elements['transcript-risk-context'].textContent,/获准任务 3/);
 assert.match(client.elements['transcript-related-alerts'].textContent,/<script>/);assert.equal(descendants(client.elements['transcript-related-alerts']).filter(n=>n.tagName==='script').length,0);
}
async function review_save_uses_csrf_and_lost_reply_is_not_replayed(){
 let saves=0;const client=app(async(path,options)=>{if(options.method==='POST'){saves++;throw new Error('reply lost');}return response(policy);});client.context.current=policy;
 client.eval('renderTranscriptReviewPolicy(current)');await client.eval('saveTranscriptReviewPolicy()');
 assert.equal(saves,1);assert.equal(client.calls[0].headers['X-Red-Magic-CSRF'],'fixture-csrf');assert.equal(client.eval('transcriptReviewRevision'),null);
 assert.match(client.elements['transcript-review-message'].textContent,/没有自动重试/);
 await assert.rejects(client.eval('saveTranscriptReviewPolicy()'),/先读取/);assert.equal(saves,1);
 await client.eval('loadTranscriptReviewPolicy()');assert.equal(client.eval('transcriptReviewRevision'),1);
}
async function customer_cannot_write_review_or_configure_semantic(){
 const client=app();client.eval("me={role:'customer'};transcriptReviewRevision=1;transcriptSemanticAvailable=true");
 await assert.rejects(client.eval('saveTranscriptReviewPolicy()'),/管理员/);
 await assert.rejects(client.eval('configureTranscriptSemantic()'),/不可用/);
 await client.eval('loadTranscriptReviewPolicy()');await client.eval('refreshTranscriptSemantic()');assert.equal(client.calls.length,0);
}
async function semantic_requires_explicit_consent_and_clears_key_on_error(){
 let saves=0;const client=app(async(path,options)=>{
  if(options.method==='POST'){saves++;assert.equal(client.elements['transcript-semantic-key'].value,'');throw new Error('lost');}
  return response({configured:false,configuration_available:true,enabled:false});
 });
 client.eval("transcriptSemanticAvailable=true;$('transcript-semantic-endpoint').value='https://review.example.test/v1/chat/completions';$('transcript-semantic-model').value='fixture-model';$('transcript-semantic-key').value='fixture-secret'");
 await assert.rejects(client.eval('configureTranscriptSemantic()'),/请先确认/);assert.equal(client.calls.length,0);
 client.eval("$('transcript-semantic-consent').checked=true");await client.eval('configureTranscriptSemantic()');
 assert.equal(saves,1);assert.equal(client.elements['transcript-semantic-key'].value,'');assert.equal(client.elements['transcript-semantic-consent'].checked,false);
 assert.equal(client.calls[0].headers['X-Red-Magic-CSRF'],'fixture-csrf');assert.equal(client.calls[0].body.api_key,'fixture-secret');
 assert.ok(!client.elements['transcript-semantic-message'].textContent.includes('fixture-secret'));
 assert.match(client.elements['transcript-semantic-state'].textContent,/未配置、未启用/);
}
async function semantic_late_reply_cannot_show_previous_admin_target(){
 let reply;const client=app(async()=>new Promise(resolve=>reply=resolve));client.eval("transcriptSemanticAvailable=true;$('transcript-semantic-consent').checked=true;$('transcript-semantic-key').value='fixture-secret'");
 const pending=client.eval('configureTranscriptSemantic()');client.eval("showLogin();me={role:'customer'}");reply(response({enabled:true,origin:'https://private-old-target.invalid'}));await pending;
 assert.equal(client.elements['transcript-semantic-key'].value,'');assert.equal(client.elements['transcript-semantic-message'].textContent,'');assert.equal(client.calls.length,1);
}
async function assembled_original_requires_verified_complete_group(){
 const original=JSON.stringify({type:'text.delta',text:'完整原文\n第二行 <script>not executable</script>'});
 const client=app(async()=>response({payload_json:'{"type":"transcript.part","text":"fragment"}',assembly_status:'complete',assembled:{source_kind:'text.delta',payload_json:original}}));
 client.context.selected=selection;client.context.rows=[entry({kind:'transcript.part',payload_json:JSON.stringify({source_kind:'text.delta',part:1,parts:2}),review:{enabled:true,status:'pending',outcome:'clear'}})];
 client.eval('transcriptSelection=selected;renderTranscriptEntries(rows,selected,0)');assert.match(client.elements['transcript-entries'].textContent,/等待完整事件后检查/);
 const button=descendants(client.elements['transcript-entries']).find(n=>n.tagName==='button');await button.onclick();
 assert.match(client.elements['transcript-entries'].textContent,/完整原事件已重组并通过中央摘要校验/);assert.match(client.elements['transcript-entries'].textContent,/完整原文\n第二行/);
 assert.equal(descendants(client.elements['transcript-entries']).filter(n=>n.tagName==='script').length,0);
}
async function semantic_results_and_backup_scope_are_not_false_passes(){
 const client=app();client.context.jobs=[{run_id:'run',status:'blocked_oversize',attempts:0,expected_head_id:'head'},
  {run_id:'run-2',status:'retry',attempts:2,expected_head_id:'head-2'},
  {run_id:'run-3',status:'completed',attempts:1,expected_head_id:'head-3',result:{verdict:'clear',summary:'<img onerror=evil()>',findings:[]}}];
 client.eval('renderTranscriptSemanticJobs(jobs)');const text=client.elements['transcript-semantic-jobs'].textContent;
 assert.match(text,/超出检查范围上限，未发送/);assert.match(text,/检查未完成，等待重试/);assert.match(text,/不证明记录内容或行为安全/);
 assert.equal(descendants(client.elements['transcript-semantic-jobs']).filter(n=>n.tagName==='img').length,0);
 assert.match(client.eval("backupContentScope(null).join(' ' )"),/旧版备份，未提供完整对话覆盖计数/);
 client.context.scope={central_received_only:true,remote_pending_included:false,transcript_entries:8,transcript_runs:2,complete_runs:1,open_runs:0,incomplete_runs:1,reviewed_runs:0,pending_reviews:2,blocked_reviews:2,captured_attachment_bytes_included:true};
 const coverage=client.eval("backupContentScope(scope).join(' ')");assert.match(coverage,/尚未回传的内容不在/);assert.match(coverage,/不完整：1/);assert.match(coverage,/附件实际字节/);assert.match(coverage,/超过检查预算未发送：2/);assert.doesNotMatch(coverage,/阻断级检查/);
 client.eval('showLogin()');assert.equal(client.elements['transcript-semantic-jobs'].textContent,'');
}
async function customer_page_hides_records_and_never_requests_them(){
 const paths=[];const client=app(async(path)=>{paths.push(path);
  if(path==='/api/stats')return response({events:0,executing:0,unknown:0,completed:0,maintenance:{retention_ok:true}});
  if(path==='/api/policy')return response({consented:false,text:'x',policy_hash:'e'.repeat(64),retention_days:14,receipt_retention_days:14});
  return response([]);});
 client.eval("me={role:'customer',customer_id:'alice',binding_id:'desk-alice'}");
 await client.eval('enter()');
 assert.equal(client.elements['events-card'].hidden,true);assert.equal(client.elements['transcripts-card'].hidden,true);
 assert.equal(client.elements['customer-policy'].hidden,false);
 assert.deepEqual(paths.filter(p=>p.startsWith('/api/events')||p.startsWith('/api/transcripts')),[]);
 client.eval('refreshLive()');await client.eval('refreshLive()');
 assert.deepEqual(paths.filter(p=>p.startsWith('/api/events')||p.startsWith('/api/transcripts')),[]);
}
async function admin_page_shows_records_and_requests_them(){
 const paths=[];const client=app(async(path)=>{paths.push(path);
  if(path==='/api/stats')return response({events:0,executing:0,unknown:0,open_alerts:0,maintenance:{retention_ok:true}});
  if(path.startsWith('/api/transcripts/status'))return response({entries:0,sessions:0,runs:0,complete_runs:0,open_runs:0,incomplete_runs:0,review_alerts:0,review_blocks:0,automatic_external_review:false,central:{}});
  return response([]);});
 await client.eval('enter()').catch(()=>{});
 assert.equal(client.elements['events-card'].hidden,false);assert.equal(client.elements['transcripts-card'].hidden,false);
 assert.equal(client.elements['customer-policy'].hidden,true);
 assert.ok(paths.some(p=>p.startsWith('/api/events')),paths.join(','));assert.ok(paths.some(p=>p.startsWith('/api/transcripts/sessions')),paths.join(','));
}
const cases={customer_page_hides_records_and_never_requests_them,admin_page_shows_records_and_requests_them,honest_status_and_literal_text,bodies_require_explicit_selection_and_original_click,pagination_keeps_customer_scope_and_does_not_merge_runs,logout_discards_late_content_and_clears_raw_display,logout_discards_late_original_read,disabled_review_and_fragments_are_not_reported_complete,risk_association_does_not_claim_forwarding,review_save_uses_csrf_and_lost_reply_is_not_replayed,customer_cannot_write_review_or_configure_semantic,semantic_requires_explicit_consent_and_clears_key_on_error,semantic_late_reply_cannot_show_previous_admin_target,assembled_original_requires_verified_complete_group,semantic_results_and_backup_scope_are_not_false_passes};
cases[input.case]().then(()=>process.stdout.write('PASS '+input.case+'\n')).catch(error=>{process.stderr.write(String(error.stack||error)+'\n');process.exitCode=1;});
'''


@unittest.skipUnless(shutil.which("node"), "Node is required for delivered UI JavaScript behavior tests.")
class AuditTranscriptUITests(unittest.TestCase):
    def run_case(self, name):
        script = audit_ui.PAGE.split('<script nonce="__NONCE__">', 1)[1].split('const restoring=', 1)[0]
        completed = subprocess.run([shutil.which("node"), "-e", HARNESS],
            input=json.dumps({"source": script, "case": name}), capture_output=True, text=True, timeout=15)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertEqual(completed.stdout.strip(), "PASS " + name)

    def test_actual_status_and_hostile_record_are_only_text(self):
        self.run_case("honest_status_and_literal_text")

    def test_content_requires_selection_and_original_requires_extra_click(self):
        self.run_case("bodies_require_explicit_selection_and_original_click")

    def test_entries_keep_customer_scope_and_use_global_cursor(self):
        self.run_case("pagination_keeps_customer_scope_and_does_not_merge_runs")

    def test_logout_and_account_change_discard_late_entries(self):
        self.run_case("logout_discards_late_content_and_clears_raw_display")

    def test_logout_discards_late_original_content(self):
        self.run_case("logout_discards_late_original_read")

    def test_disabled_checks_and_partial_events_do_not_claim_completion(self):
        self.run_case("disabled_review_and_fragments_are_not_reported_complete")

    def test_relay_association_is_separate_evidence_and_safe_text(self):
        self.run_case("risk_association_does_not_claim_forwarding")

    def test_lost_review_save_response_requires_reload_without_post_replay(self):
        self.run_case("review_save_uses_csrf_and_lost_reply_is_not_replayed")

    def test_customer_page_hides_message_and_session_sections_and_never_requests_them(self):
        self.run_case("customer_page_hides_records_and_never_requests_them")

    def test_admin_page_still_shows_and_requests_records(self):
        self.run_case("admin_page_shows_records_and_requests_them")

    def test_customer_cannot_configure_review(self):
        self.run_case("customer_cannot_write_review_or_configure_semantic")

    def test_semantic_requires_explicit_data_sharing_and_clears_api_key(self):
        self.run_case("semantic_requires_explicit_consent_and_clears_key_on_error")

    def test_late_semantic_reply_does_not_repopulate_after_logout(self):
        self.run_case("semantic_late_reply_cannot_show_previous_admin_target")

    def test_reassembled_original_is_readable_and_pending_review_stays_pending(self):
        self.run_case("assembled_original_requires_verified_complete_group")

    def test_semantic_failures_and_old_backup_scope_do_not_claim_completion(self):
        self.run_case("semantic_results_and_backup_scope_are_not_false_passes")


if __name__ == "__main__":
    unittest.main()
