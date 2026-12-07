"""Execute the shipped JavaScript with Node and a small DOM/fetch harness.

These verify request and UI-state behavior, not browser layout, CSP or native
downloads. The separate Chromium acceptance remains required for those gates.
"""
from __future__ import annotations

import json
import shutil
import subprocess
import unittest

from provisioning import web_ui


HARNESS = r'''
const assert=require('node:assert/strict'), fs=require('node:fs'), vm=require('node:vm');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const A='a'.repeat(32), B='b'.repeat(32), C='c'.repeat(32);
function row(id,state='prepared',operation='user_apply',result){return {id,state,operation,mutating:operation.endsWith('_apply'),label:'测试管理任务',created_at:'2026-11-14T12:00:00Z',updated_at:'2026-11-14T12:00:01Z',elapsed_seconds:1,...(result?{result}:{})};}
const response=(data,status=200)=>({ok:status>=200&&status<300,status,json:async()=>JSON.parse(JSON.stringify(data))});
function app(transport){
 const elements={}, all=[], calls=[];
 function element(tag='div'){
  const e={tagName:tag,children:[],className:'',textContent:'',hidden:false,disabled:false,value:'',dataset:{},
   append(...children){this.children.push(...children);},replaceChildren(...children){this.children=[...children];},
   addEventListener(){},focus(){},close(){this.open=false;},showModal(){this.open=true;},reportValidity(){return true;},remove(){}};
  e.classList={contains:c=>e.className.split(' ').includes(c),toggle(c,on){const selected=new Set(e.className.split(' ').filter(Boolean));on?selected.add(c):selected.delete(c);e.className=[...selected].join(' ');},add(c){this.toggle(c,true);},remove(c){this.toggle(c,false);}};
  all.push(e);return e;
 }
 const document={getElementById:id=>elements[id]||(elements[id]=Object.assign(element(),{id})),createElement:element,
   querySelector:()=>null,querySelectorAll:selector=>selector==='button'?all.filter(e=>e.tagName==='button'):[],body:element('body')};
 const context=vm.createContext({document,AbortController,Date,Promise,Set,JSON,Object,Number,Error,
  setTimeout:(fn,delay)=>setTimeout(fn,delay===15000?15000:0),clearTimeout,
  fetch:async(path,options)=>{calls.push({path,method:options.method||'GET',body:options.body?JSON.parse(options.body):null});return transport(path,options,calls);}});
 vm.runInContext(input.source,context);
 vm.runInContext("csrf='fixture-csrf';",context);
 return {context,elements,calls,eval:source=>vm.runInContext(source,context)};
}
async function lost_reply(){
 let current=row(A), polls=0, sends=0;
 const other=row(B,'complete','extension_apply',{marker:'another-tab'});
 const client=app(async(path,options)=>{
  if(path==='/api/job-intents')return response({job_id:A},201);
  if(path==='/api/jobs'&&options.method==='POST'){
   const sent=JSON.parse(options.body);assert.equal(sent.intent_id,A);sends++;current=row(A,'complete','user_apply',{marker:'original'});throw new TypeError('reply lost');
  }
  if(path==='/api/jobs/'+A){if(polls++===0)throw new TypeError('first poll lost');return response(current);}
  if(path==='/api/jobs')return response({jobs:[other,current]});
  throw new Error('unexpected path '+path);
 });
 client.context.supplied={confirmation_id:'fixture',secrets:{api_key:'must-be-cleared'}};
 const result=await client.eval("job('user_apply',supplied)");
 assert.equal(result.marker,'original');assert.equal(sends,1);assert.equal(polls,2);
 assert.equal(client.eval('tasksBlocked()'),false);
 assert.deepEqual(client.context.supplied.secrets,{});
 assert.equal(client.elements['connection-state'].textContent,'需要重新检查');
 assert.equal(client.calls.filter(c=>c.method==='POST'&&c.path==='/api/jobs').length,1);
 assert.equal(client.calls.filter(c=>c.path==='/api/jobs/'+B).length,0);
}
async function unaccepted_cancel(){
 let current=row(A), sends=0;
 const client=app(async(path,options)=>{
  if(path==='/api/job-intents')return response({job_id:A},201);
  if(path==='/api/jobs'&&options.method==='POST'){sends++;throw new TypeError('execution was not delivered');}
  if(path==='/api/jobs/'+A)return response(current);
  if(path==='/api/jobs')return response({jobs:[current]});
  if(path==='/api/job-intents/'+A+'/cancel'){current=row(A,'canceled');return response({canceled:true,job:current});}
  throw new Error('unexpected path '+path);
 });
 await assert.rejects(client.eval("job('user_apply',{confirmation_id:'fixture'})"),/尚未确认/);
 assert.equal(client.eval('tasksBlocked()'),true);
 const before=client.calls.length;
 await assert.rejects(client.eval("job('extension_apply',{})"),/先核对/);
 assert.equal(client.calls.length,before);
 await client.eval("cancelTask('"+A+"')");
 assert.equal(client.eval('tasksBlocked()'),false);assert.equal(sends,1);
}
async function preparation_reply_lost(){
 let records=[row(B)];
 const client=app(async(path,options)=>{
  if(path==='/api/job-intents'){records.unshift(row(A));throw new TypeError('preparation reply lost');}
  if(path==='/api/jobs'&&options.method!=='POST')return response({jobs:records});
  if(path==='/api/job-intents/'+A+'/cancel'){records=records.map(r=>r.id===A?row(A,'canceled'):r);return response({canceled:true,job:records.find(r=>r.id===A)});}
  throw new Error('unexpected execution '+path);
 });
 await assert.rejects(client.eval("job('user_apply',{confirmation_id:'fixture'})"),/执行请求尚未发送/);
 assert.equal(client.calls.filter(c=>c.path==='/api/jobs'&&c.method==='POST').length,0);
 assert.equal(client.calls.filter(c=>c.path.startsWith('/api/jobs/')).length,0);
 assert.equal(client.eval('tasksBlocked()'),true);
 await client.eval("cancelTask('"+A+"')");
 assert.equal(client.eval('tasksBlocked()'),true,'another tab still has an unresolved preparation');
}
async function refreshed_page(){
 const records={};records[A]=row(A,'running','user_apply');records[B]=row(B,'queued','extension_apply');
 const client=app(async(path,options)=>{
  if(path==='/api/jobs'&&options.method==='POST'){
   assert.equal(JSON.parse(options.body).operation,'overview');
   records[C]=row(C,'complete','overview',{name:'fixture',installation_label:'已完成',selection:{mode:'tunnel'},updates:{mode:'check'},extensions:[]});
   return response({job_id:C},202);
  }
  if(path==='/api/jobs')return response({jobs:Object.values(records).reverse()});
  if(path.startsWith('/api/jobs/')){const id=path.split('/').pop();if(id===A)records[id]=row(A,'complete','user_apply',{marker:'original'});if(id===B)records[id]=row(B,'complete','extension_apply',{restart_required:true});return response(records[id]);}
  throw new Error('unexpected path '+path);
 });
 await client.eval('showShell()');
 assert.equal(client.calls.filter(c=>c.method==='POST').length,1,'refresh may only request an overview, not replay mutations');
 assert.ok(client.calls.some(c=>c.path==='/api/jobs/'+A));assert.ok(client.calls.some(c=>c.path==='/api/jobs/'+B));
 assert.equal(client.eval('restartRequired'),true);
 assert.equal(client.elements.restart.hidden,false);
 const before=client.calls.length;await assert.rejects(client.eval("job('user_apply',{})"),/新版管理台/);assert.equal(client.calls.length,before);
}
async function historical_check_invalidated(){
 const client=app(async(path,options)=>{
  if(path==='/api/job-intents')return response({error:{reason:'busy',message:'准备未完成'}},429);
  if(path==='/api/jobs'&&options.method==='POST'){assert.equal(JSON.parse(options.body).operation,'overview');return response({job_id:C},202);}
  if(path==='/api/jobs/'+C)return response(row(C,'complete','overview',{name:'fixture',runtime_status:'unchecked',selection:{mode:'tunnel'},updates:{},extensions:[]}));
  if(path==='/api/jobs')return response({jobs:[]});
  throw new Error('unexpected path '+path);
 });
 client.eval("showConnectionCheck({status:'ready',checked_at:'2026-11-14T12:00:00Z'});");
 assert.equal(client.elements['connection-state'].textContent,'检查通过');assert.match(client.elements['connection-checked-at'].textContent,/2026/);
 await assert.rejects(client.eval("job('user_apply',{})"),/准备未完成/);
 assert.equal(client.elements['connection-state'].textContent,'需要重新检查');assert.equal(client.elements['check-result'].hidden,true);
 await client.eval('loadOverview()');
 assert.equal(client.elements['connection-state'].textContent,'需要重新检查');assert.match(client.elements['connection-checked-at'].textContent,/上次检查/);
 client.eval("showConnectionCheck({status:'ready',checked_at:'2026-11-14T12:10:00Z'});");
 assert.equal(client.elements['connection-state'].textContent,'检查通过');assert.match(client.elements['connection-checked-at'].textContent,/仅代表该时间点/);
}
async function missing_original(){
 const client=app(async(path,options)=>{
  if(path==='/api/job-intents')return response({job_id:A},201);
  if(path==='/api/jobs'&&options.method==='POST')throw new TypeError('lost execution reply');
  if(path==='/api/jobs/'+A)return response({error:{reason:'not_found',message:'record unavailable'}},404);
  if(path==='/api/jobs')return response({jobs:[]});
  throw new Error('unexpected path '+path);
 });
 await assert.rejects(client.eval("job('user_apply',{})"),/缺少记录不代表没有执行/);
 assert.equal(client.eval('tasksBlocked()'),true);
 const before=client.calls.length;await assert.rejects(client.eval("job('user_apply',{})"),/先核对/);assert.equal(client.calls.length,before);
}
async function bounded_read_retries(){
 let requests=0;
 const client=app(async()=>{requests++;throw new TypeError('offline');});
 await assert.rejects(client.eval("readTask('"+A+"')"),/连接暂时中断/);
 assert.equal(requests,4);assert.equal(client.calls.filter(c=>c.method==='POST').length,0);
}
async function quota_flow(lostReply=false){
 // Drive the shipped dialog, job, confirmation and redraw functions together.
 // A deferred backend result checks that closing the confirmation is not
 // mistaken for a completed mutation. This is DOM/fetch behavior, not Chromium.
 let user={name:'alice',key_id:'stable-alice',status:'active',account:'fixture account',models:['provider/*'],
           limits:{daily_tokens:200000,monthly_cost:'20.00',max_concurrency:2,rpm:30}};
 const records=new Map(), tickets=new Map(), executions=[];
 let serial=0, mutationId=null, finishMutation=null, lostPoll=false;
 const copy=value=>JSON.parse(JSON.stringify(value));
 const nextId=()=>String(++serial).padStart(32,'0');
 const client=app(async(path,options)=>{
  if(path==='/api/job-intents'){
   const body=JSON.parse(options.body);assert.equal(body.operation,'user_apply');
   const id=nextId();records.set(id,row(id));return response({job_id:id},201);
  }
  if(path==='/api/jobs'&&options.method==='POST'){
   const body=JSON.parse(options.body), args=body.arguments;
   if(body.operation==='users'){
    const id=nextId();records.set(id,row(id,'complete','users',{users:[copy(user)]}));return response({job_id:id},202);
   }
   if(body.operation==='user_preview'){
    assert.equal(args.name,'alice');assert.equal(args.key_id,'stable-alice');assert.equal(args.action,'limits');
    assert.deepEqual(args.values,{daily_tokens:350000,monthly_cost:'20.00',max_concurrency:2,rpm:30});
    const id=nextId(), ticket='preview-'+id, after={...copy(user),limits:copy(args.values)};
    tickets.set(ticket,after);
    records.set(id,row(id,'complete','user_preview',{confirmation_id:ticket,summary:{before:copy(user),after},secret_fields:[]}));
    return response({job_id:id},202);
   }
   assert.equal(body.operation,'user_apply');assert.equal(records.get(body.intent_id).state,'prepared');
   assert.deepEqual(Object.keys(args),['confirmation_id']);assert.ok(tickets.has(args.confirmation_id));
   mutationId=body.intent_id;executions.push(mutationId);
   const after=tickets.get(args.confirmation_id);tickets.delete(args.confirmation_id);
   records.set(mutationId,row(mutationId,'running'));
   finishMutation=()=>{user=after;records.set(mutationId,row(mutationId,'complete','user_apply',{status:'complete',user:copy(user)}));};
   if(lostReply)throw new TypeError('execution reply lost');
   return response({job_id:mutationId},202);
  }
  if(path==='/api/jobs')return response({jobs:Array.from(records.values()).reverse()});
  if(path.startsWith('/api/jobs/')){
   const id=path.split('/').pop();assert.ok(records.has(id));
   if(lostReply&&id===mutationId&&!lostPoll){lostPoll=true;throw new TypeError('first mutation poll lost');}
   return response(records.get(id));
  }
  throw new Error('unexpected quota request '+path);
 });
 const until=async predicate=>{for(let i=0;i<100;i++){if(predicate())return;await new Promise(resolve=>setImmediate(resolve));}throw new Error('quota flow did not reach expected state');};
 const descendants=e=>[e,...(e.children||[]).flatMap(descendants)];
 const textOf=e=>descendants(e).map(n=>n.textContent||'').join(' ');
 client.context.initialUser=copy(user);
 client.eval('selectedUser=initialUser;users=[initialUser];drawUser();');
 const preview=async()=>{
  const pending=client.eval('act(()=>limitsDialog(selectedUser))');
  assert.equal(client.elements['dialog-title'].textContent,'调整 alice 的额度');
  const input=descendants(client.elements['dialog-body']).find(e=>e.name==='daily_tokens');
  input.value='350000';client.elements['dialog-confirm'].onclick();
  await until(()=>client.elements.dialog.open&&client.elements['dialog-title'].textContent==='确认用户修改');
  assert.equal(user.limits.daily_tokens,200000);assert.equal(executions.length,0);
  assert.match(textOf(client.elements['dialog-body']),/350000/);
  return {pending};
 };
 const canceled=await preview();client.elements['dialog-cancel'].onclick();await canceled.pending;
 assert.equal(user.limits.daily_tokens,200000);assert.equal(executions.length,0);assert.equal(client.eval('busy'),false);
 const confirmed=await preview();client.elements['dialog-confirm'].onclick();
 await until(()=>finishMutation!==null);
 assert.equal(client.elements.dialog.open,false);assert.equal(client.eval('busy'),true);
 assert.equal(user.limits.daily_tokens,200000);assert.equal(client.eval('selectedUser.limits.daily_tokens'),200000);
 assert.equal(client.elements.busy.hidden,false);assert.equal(executions.length,1);
 finishMutation();await confirmed.pending;
 assert.equal(user.limits.daily_tokens,350000);assert.equal(client.eval('selectedUser.limits.daily_tokens'),350000);
 assert.match(textOf(client.elements['user-details']),/350000/);
 assert.equal(client.elements['connection-state'].textContent,'需要重新检查');
 assert.equal(client.eval('busy'),false);assert.equal(client.elements.busy.hidden,true);
 assert.equal(client.eval('tasksBlocked()'),false);
 assert.equal(client.calls.filter(c=>c.method==='POST'&&c.path==='/api/jobs'&&c.body.operation==='user_apply').length,1);
 const polls=client.calls.filter(c=>c.path==='/api/jobs/'+mutationId);
 assert.ok(polls.length>=1);if(lostReply){assert.equal(lostPoll,true);assert.ok(polls.length>=2);}
 assert.equal(client.elements.message.textContent,'用户操作已完成。');
}
const cases={lost_reply,unaccepted_cancel,preparation_reply_lost,refreshed_page,historical_check_invalidated,missing_original,bounded_read_retries,
 quota_confirm_redraw:()=>quota_flow(false),quota_lost_reply_redraw:()=>quota_flow(true)};
cases[input.case]().then(()=>process.stdout.write('PASS '+input.case+'\n')).catch(error=>{process.stderr.write(String(error.stack||error)+'\n');process.exitCode=1;});
'''


@unittest.skipUnless(shutil.which("node"), "Node is required to execute shipped frontend behavior tests.")
class FrontendBehaviorTests(unittest.TestCase):
    def run_case(self, name):
        script = web_ui.PAGE.split('<script nonce="__NONCE__">', 1)[1].split("$('login-form').addEventListener", 1)[0]
        completed = subprocess.run([shutil.which("node"), "-e", HARNESS],
                                   input=json.dumps({"source": script, "case": name}),
                                   capture_output=True, text=True, timeout=15)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertEqual(completed.stdout.strip(), "PASS " + name)

    def test_lost_post_reply_and_transient_get_failure_never_repost(self):
        self.run_case("lost_reply")

    def test_unaccepted_execution_stays_blocked_until_atomic_cancel(self):
        self.run_case("unaccepted_cancel")

    def test_lost_preparation_does_not_guess_another_tabs_job(self):
        self.run_case("preparation_reply_lost")

    def test_refresh_recovers_each_id_and_preserves_restart_barrier(self):
        self.run_case("refreshed_page")

    def test_connection_result_is_dated_and_invalidated_even_on_failed_change(self):
        self.run_case("historical_check_invalidated")

    def test_missing_original_record_keeps_modifications_blocked(self):
        self.run_case("missing_original")

    def test_read_retries_are_bounded_and_never_send_post(self):
        self.run_case("bounded_read_retries")

    def test_quota_cancel_then_confirm_waits_for_backend_and_redraws_actual_value(self):
        self.run_case("quota_confirm_redraw")

    def test_quota_lost_reply_queries_original_then_redraws_without_second_execution(self):
        self.run_case("quota_lost_reply_redraw")


if __name__ == "__main__":
    unittest.main()
