"""Run the delivered maintenance JavaScript; this is not browser-layout QA."""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest

from provisioning import audit_ui


HARNESS = r'''
const assert=require('node:assert/strict'), fs=require('node:fs'), vm=require('node:vm');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const A='01234567-89ab-4cde-8123-456789abcdef', B='11234567-89ab-4cde-8123-456789abcdef';
const result=(data,status=200)=>({ok:status>=200&&status<300,status,json:async()=>({ok:true,result:data})});
const failure=(status=404)=>({ok:false,status,json:async()=>({ok:false,error:{message:'结果尚未核验'}})});
const job=(id=A,status='running',action='check-health')=>({request_id:id,action,status,created_at:1795330000,started_at:1795330001,finished_at:null,result:null,reason:null});
const snapshot=(jobs=[],extra={})=>({available:true,writes_allowed:true,jobs,observations:{},active_request_id:jobs.find(j=>['running','queued'].includes(j.status))?.request_id||null,...extra});
function app(transport){
 const elements={},calls=[];let ids=0;
 class Element {
  constructor(tag='div'){Object.assign(this,{tagName:tag,children:[],className:'',hidden:false,disabled:false,value:'',dataset:{},_text:''});}
  set textContent(value){this._text=String(value);this.children=[];}
  get textContent(){return this._text+this.children.map(c=>c.textContent??String(c)).join('');}
  get firstChild(){return this.children[0]||null;}
  append(...nodes){this.children.push(...nodes);}
  removeChild(node){this.children.splice(this.children.indexOf(node),1);}
  close(){} showModal(){}
 }
 const document={hidden:false,getElementById:id=>elements[id]||(elements[id]=new Element()),createElement:tag=>new Element(tag)};
 const context=vm.createContext({document,Node:Element,Date,Promise,JSON,Object,Number,Error,URL,AbortController,
  crypto:{randomUUID:()=>{ids++;return ids===1?A:B;}},
  setTimeout:(fn,ms)=>setTimeout(fn,ms===15000?20:ms),clearTimeout,
  setInterval:()=>1,clearInterval:()=>{},window:{confirm:()=>true},location:{origin:'http://127.0.0.1:17645'},
  fetch:async(path,options)=>{calls.push({path,method:options.method,body:options.body?JSON.parse(options.body):null});return transport(path,options,calls);}});
 vm.runInContext(input.source,context);
 vm.runInContext("csrf='fixture-csrf';me={role:'admin'};operationsAvailable=true;operationSnapshot={writes_allowed:true,active_request_id:null};",context);
 return {context,elements,calls,ids:()=>ids,eval:s=>vm.runInContext(s,context)};
}
async function accepted_reply_lost(){
 let current;
 const client=app(async(path,options)=>{
  if(path==='/api/operations'&&options.method==='POST'){current=job(A,'succeeded');throw new Error('response lost');}
  if(path==='/api/operations')return result(snapshot([current]));
  throw new Error('unexpected path '+path);
 });
 await client.eval("submitOperation('check-health')");
 assert.equal(client.calls.filter(c=>c.method==='POST').length,1);
 assert.equal(client.eval('pendingOperation'),null);
 assert.equal(client.ids(),1);assert.match(client.elements['operation-message'].textContent,/已完成/);
}
async function unaccepted_requires_same_id(){
 let sends=0,current;
 const client=app(async(path,options)=>{
  if(path==='/api/operations'&&options.method==='POST'){
   const body=JSON.parse(options.body);assert.equal(body.request_id,A);assert.equal(body.action,'check-health');
   if(++sends===1)throw new Error('request not delivered');current=job(A,'succeeded');return result(current,202);
  }
  if(path==='/api/operations')return result(snapshot(current?[current]:[]));
  if(path==='/api/operations/'+A)return failure();
  throw new Error('unexpected path '+path);
 });
 await client.eval("submitOperation('check-health')");
 assert.equal(sends,1);assert.equal(client.eval('pendingOperation.request_id'),A);
 assert.equal(client.eval('pendingOperation.unconfirmed'),true);
 const before=client.calls.length;
 await assert.rejects(client.eval("submitOperation('enable-checks')"),/先核对/);
 assert.equal(client.calls.length,before);assert.equal(client.elements['operation-health'].disabled,true);
 await client.eval('retryOperation()');
 assert.equal(sends,2);assert.equal(client.ids(),1);assert.equal(client.eval('pendingOperation'),null);
}
async function reload_is_read_only(){
 let current=job(A);
 const client=app(async(path,options)=>{assert.equal(options.method,'GET');assert.equal(path,'/api/operations');return result(snapshot([current]));});
 await client.eval('refreshOperations()');
 assert.equal(client.elements['operation-health'].disabled,true);
 await assert.rejects(client.eval("submitOperation('check-health')"),/先核对/);
 current=job(A,'succeeded');await client.eval('refreshOperations()');
 assert.equal(client.elements['operation-health'].disabled,false);
 assert.equal(client.calls.filter(c=>c.method==='POST').length,0);
}
async function original_id_only(){
 const client=app(async(path,options)=>{
  if(options.method==='POST')throw new Error('reply lost');
  if(path==='/api/operations')return result(snapshot([job(B,'succeeded','enable-checks')]));
  if(path==='/api/operations/'+A)return result(job(A,'unknown'));
  throw new Error('wrong job looked up '+path);
 });
 await client.eval("submitOperation('check-health')");
 assert.equal(client.eval('pendingOperation'),null);
 assert.equal(client.calls.filter(c=>c.method==='POST').length,1);
 assert.ok(client.calls.some(c=>c.path==='/api/operations/'+A));
 assert.ok(!client.calls.some(c=>c.path==='/api/operations/'+B));
 assert.match(client.elements['operation-message'].textContent,/未知/);
}
async function read_and_role_barriers(){
 const client=app(async()=>{throw new Error('must not issue request');});
 client.eval('operationSnapshot.writes_allowed=false');
 await assert.rejects(client.eval("submitOperation('enable-checks')"),/先核对/);
 client.eval("operationSnapshot.writes_allowed=true;me={role:'customer'}");
 await assert.rejects(client.eval("submitOperation('check-health')"),/先核对/);
 await client.eval('refreshOperations()');
 assert.equal(client.calls.length,0);assert.equal(client.ids(),0);
}
async function safe_text_and_timestamp(){
 const client=app(async()=>{throw new Error('no request');});
 client.context.injected=job(A,'failed');client.context.injected.reason='<img src=x onerror=alert(1)>';
 client.eval("pendingOperation={request_id:'"+A+"'};observeOperation(injected)");
 assert.equal(client.elements['operation-message'].children.length,0);
 assert.ok(!Object.hasOwn(client.elements['operation-message'],'innerHTML'));
 client.eval("renderOperationObservations({health:{application_ready_verified:true,checked_at:1795330000}})");
 assert.match(client.elements['operations-observations'].textContent,/仅代表检查时刻/);
 assert.match(client.elements['operations-observations'].textContent,/2026/);
 client.eval("renderOperationJobs([injected]);showLogin()");
 assert.equal(client.elements['operations-history'].children.length,0);
 assert.equal(client.elements['operation-message'].textContent,'');
 assert.equal(client.eval('operationsAvailable'),false);
}
async function safe_failure_does_not_clear_pending(){
 const client=app(async(path,options)=>{if(options.method==='POST')throw new Error('lost');return failure(503);});
 await client.eval("submitOperation('check-repositories')");
 await client.eval('refreshOperations()');
 assert.equal(client.eval('pendingOperation.request_id'),A);
 assert.equal(client.calls.filter(c=>c.method==='POST').length,1);
 assert.equal(client.elements['operation-repositories'].disabled,true);
}
async function timeout_keeps_original_request(){
 const client=app(async(path,options)=>new Promise((resolve,reject)=>options.signal.addEventListener('abort',()=>reject(new Error('deadline')),{once:true})));
 await client.eval("submitOperation('check-health')");
 assert.equal(client.eval('pendingOperation.request_id'),A);
 assert.equal(client.eval('operationLoading'),false);
 assert.equal(client.calls.filter(c=>c.method==='POST').length,1);
 assert.equal(client.elements['operation-health'].disabled,true);
}
async function late_admin_snapshot_is_discarded(){
 let respond;
 const client=app(async()=>new Promise(resolve=>{respond=resolve;}));
 const pending=client.eval('refreshOperations()');
 client.eval("showLogin();me={role:'customer'}");
 respond(result(snapshot([job(A,'succeeded')])));await pending;
 assert.equal(client.elements['operations-history'].children.length,0);
 assert.equal(client.eval('operationSnapshot'),null);
}
async function slow_live_refresh_does_not_overlap(){
 let respond;
 const client=app(async(path)=>{assert.equal(path,'/api/stats');return new Promise(resolve=>{respond=resolve;});});
 client.eval("me={role:'customer'}");
 const pending=client.eval('refreshLive()');
 await client.eval('refreshLive()');assert.equal(client.calls.length,1);
 respond(result({events:0,executing:0,completed:0}));await pending;
 assert.equal(client.eval('liveRefreshing'),false);
}
const cases={accepted_reply_lost,unaccepted_requires_same_id,reload_is_read_only,original_id_only,read_and_role_barriers,safe_text_and_timestamp,safe_failure_does_not_clear_pending,timeout_keeps_original_request,late_admin_snapshot_is_discarded,slow_live_refresh_does_not_overlap};
cases[input.case]().then(()=>process.stdout.write('PASS '+input.case+'\n')).catch(e=>{process.stderr.write(String(e.stack||e)+'\n');process.exitCode=1;});
'''


@unittest.skipUnless(shutil.which("node"), "Node is required for delivered UI JavaScript behavior tests.")
class AuditOperationsFrontendTests(unittest.TestCase):
    def run_case(self, name):
        script = audit_ui.PAGE.split('<script nonce="__NONCE__">', 1)[1].split('const restoring=', 1)[0]
        completed = subprocess.run([shutil.which("node"), "-e", HARNESS],
            input=json.dumps({"source": script, "case": name}), capture_output=True, text=True, timeout=15)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertEqual(completed.stdout.strip(), "PASS " + name)

    def test_lost_reply_recovers_original_receipt_without_post_replay(self):
        self.run_case("accepted_reply_lost")

    def test_unaccepted_request_blocks_new_jobs_and_explicit_retry_keeps_id(self):
        self.run_case("unaccepted_requires_same_id")

    def test_reload_and_polling_only_read_and_respect_active_job(self):
        self.run_case("reload_is_read_only")

    def test_another_tabs_job_is_never_mistaken_for_original(self):
        self.run_case("original_id_only")

    def test_customer_and_closed_writer_cannot_submit(self):
        self.run_case("read_and_role_barriers")

    def test_untrusted_text_is_not_html_and_health_is_dated_and_logout_clears(self):
        self.run_case("safe_text_and_timestamp")

    def test_failed_read_does_not_replay_or_forget_pending_request(self):
        self.run_case("safe_failure_does_not_clear_pending")

    def test_network_timeout_is_bounded_and_does_not_replay_post(self):
        self.run_case("timeout_keeps_original_request")

    def test_late_admin_result_cannot_repopulate_after_logout(self):
        self.run_case("late_admin_snapshot_is_discarded")

    def test_slow_poll_does_not_start_overlapping_live_refreshes(self):
        self.run_case("slow_live_refresh_does_not_overlap")


if __name__ == "__main__":
    unittest.main()
