"""Execute shipped hub JavaScript; this is behavior verification, not browser QA."""
import json
import re
import shutil
import subprocess
import unittest

from provisioning import operations_hub_ui as ui


HARNESS = r'''
const assert=require('node:assert/strict'),fs=require('node:fs'),vm=require('node:vm');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const ok=(data,status=200)=>({ok:status>=200&&status<300,status,json:async()=>data});
const fail=(status=401)=>ok({error:{message:'请重新登录或核查原结果。'}},status);
const basic={cards:[{id:'desk',label:'受管工作区',selected:true,status:'not_prepared',message:'尚未准备',directory:'/private/desk',actions:[{id:'offline',label:'一键离线检查'},{id:'online',label:'检查实际连接'}]}]};
const fallback=url=>url==='/api/session'?ok({csrf:'csrf-token'}):url==='/api/overview'?ok(basic):url==='/api/jobs'?ok({jobs:[]}):fail(404);
const tick=()=>new Promise(resolve=>setImmediate(resolve));
function deferred(){let resolve,reject;const promise=new Promise((a,b)=>{resolve=a;reject=b;});return {promise,resolve,reject};}
function app(transport=fallback){
 const elements={},calls=[],timers=new Map(),events={};let timerId=0;
 class Element{
  constructor(tag='div'){Object.assign(this,{tagName:tag,children:[],className:'',hidden:false,disabled:false,value:'',_text:''});}
  set textContent(value){this._text=String(value);this.children=[];}
  get textContent(){return this._text+this.children.map(c=>c.textContent??String(c)).join('');}
  set innerHTML(value){throw new Error('dynamic innerHTML is forbidden');}
  append(...items){this.children.push(...items);}
 }
 const document={getElementById:id=>elements[id]||(elements[id]=new Element()),createElement:tag=>new Element(tag)};
 const context=vm.createContext({document,URL,Date,Promise,JSON,Object,Number,String,Error,Map,Set,AbortController,encodeURIComponent,
  setTimeout:(fn,ms)=>{const id=++timerId;timers.set(id,{fn,ms});return id;},clearTimeout:id=>timers.delete(id),
  window:{addEventListener:(name,fn)=>events[name]=fn},
  fetch:async(url,options)=>{calls.push({url,method:options.method,headers:options.headers,body:options.body?JSON.parse(options.body):null,signal:options.signal});return transport(url,options,calls);}});
 vm.runInContext(input.source,context);
 return {context,elements,calls,timers,events,eval:s=>vm.runInContext(s,context),settle:async()=>{await tick();await tick();}};
}
async function initial_reads_only(){const a=app();await a.settle();assert.deepEqual(a.calls.map(c=>c.method),['GET','GET','GET']);assert.deepEqual(a.calls.map(c=>c.url),['/api/session','/api/overview','/api/jobs']);assert.equal(a.elements.workspace.hidden,false);assert.match(a.elements.cards.textContent,/尚未准备/);}
async function reload_never_repeats_diagnostic(){const a=app(url=>url==='/api/jobs'?ok({jobs:[{id:'job-previous',label:'检查连接',state:'running'}]}):fallback(url));await a.settle();assert(a.calls.every(c=>c.method==='GET'));assert.equal(a.eval('checking'),true);const scheduled=[...a.timers.values()].find(t=>t.ms===1200);assert(scheduled);await scheduled.fn();await a.settle();assert(a.calls.every(c=>c.method==='GET'));}
async function explicit_offline_uses_fixed_action(){const a=app((url,options)=>{if(url==='/api/jobs'&&options.method==='POST')return ok({job_id:'job-one'},202);if(url==='/api/jobs/job-one')return ok({state:'complete',result:{status:'attention',offline:true,model_called:false,checks:[]}});return fallback(url);});await a.settle();await a.eval("submitCheck('desk','offline')");const posts=a.calls.filter(c=>c.method==='POST');assert.equal(posts.length,1);assert.deepEqual(posts[0].body,{operation:'check',arguments:{target:'desk',offline:true}});assert.equal(posts[0].headers['X-CGK-CSRF'],'csrf-token');assert.match(a.elements.cards.textContent,/没有调用模型/);}
async function explicit_online_does_not_send_paths(){const a=app((url,options)=>{if(url==='/api/jobs'&&options.method==='POST')return ok({job_id:'job-two'},202);if(url==='/api/jobs/job-two')return ok({state:'running'});return fallback(url);});await a.settle();await a.eval("submitCheck('audit','online')");const body=a.calls.find(c=>c.method==='POST').body;assert.deepEqual(body,{operation:'check',arguments:{target:'audit',offline:false}});assert(!JSON.stringify(body).includes('/private'));}
async function history_button_only_requests_snapshot(){const a=app((url,options)=>{if(url==='/api/jobs'&&options.method==='POST')return ok({job_id:'history-one'},202);if(url==='/api/jobs/history-one')return ok({state:'complete',result:{status:'ready',capacities:{active:8,archived:128},active_count:1,archived_count:0,active:[]}});return fallback(url);});await a.settle();await a.eval("submitCheck('desk','upgrade-history')");assert.deepEqual(a.calls.find(c=>c.method==='POST').body,{operation:'extension_status',arguments:{target:'desk',section:'upgrade-history'}});assert.match(a.elements.cards.textContent,/0 字节/);}
async function lost_reply_is_queried_without_repost(){let posts=0;const a=app((url,options)=>{if(url==='/api/jobs'&&options.method==='POST'){posts++;throw new Error('reply lost');}if(url==='/api/jobs'&&posts)return ok({jobs:[{id:'existing-job',label:'检查连接',state:'running'}]});return fallback(url);});await a.settle();await a.eval("submitCheck('desk','online')");assert.equal(posts,1);assert.equal(a.eval('checking'),true);assert.match(a.elements.message.textContent,/查询原任务/);await a.eval("submitCheck('desk','offline')");assert.equal(posts,1);}
async function original_job_query_is_read_only(){const a=app(url=>url==='/api/jobs/existing-job'?ok({state:'complete',result:{status:'ready',model_called:false}}):fallback(url));await a.settle();const before=a.calls.length;await a.eval("showJob('existing-job')");assert.deepEqual(a.calls.slice(before).map(c=>[c.url,c.method]),[['/api/jobs/existing-job','GET']]);assert.equal(a.elements['job-result'].hidden,false);}
async function logout_clears_sensitive_view_and_drops_late_reply(){const pending=deferred();let reads=0;const a=app((url,options)=>{if(url==='/api/overview'&&++reads===2)return pending.promise;if(url==='/api/logout')return ok({status:'logged_out'});return fallback(url);});await a.settle();const refresh=a.eval('refreshOverview()');await tick();await a.eval('logout()');assert.equal(a.elements.cards.textContent,'');assert.equal(a.elements.jobs.textContent,'');assert.equal(a.eval('csrf'),'');pending.resolve(ok({cards:[{id:'desk',label:'PRIVATE LATE',status:'selected',actions:[]}]}));await refresh;assert.equal(a.elements.cards.textContent,'');assert.equal(a.elements.workspace.hidden,true);assert(a.calls.filter(c=>c.url==='/api/overview').at(-1).signal.aborted);}
async function pagehide_cancels_poll_and_clears_data(){const a=app(url=>url==='/api/jobs'?ok({jobs:[{id:'job',label:'检查连接',state:'running'}]}):fallback(url));await a.settle();assert([...a.timers.values()].some(t=>t.ms===1200));a.events.pagehide();assert.equal(a.timers.size,0);assert.equal(a.elements.cards.textContent,'');assert.equal(a.eval('csrf'),'');}
async function acceptance_text_stays_text_and_attestations_stay_explicit(){const a=app();await a.settle();a.eval(`renderOverview({cards:[{id:'personal_acceptance',label:'<img src=x onerror=evil()>',status:'selected',result:'user_acceptance_recorded',message:'本人确认不等于生产验证',steps:[{label:'真实任务',status:'passed',evidence_type:'user_attested'},{label:'恢复',status:'passed',evidence_type:'automated'}],actions:[]}]})`);const text=a.elements.cards.textContent;assert.match(text,/<img src=x onerror=evil\(\)>/);assert.match(text,/本人确认/);assert.match(text,/程序检查/);assert.match(text,/不等于生产验证/);}
async function links_are_only_fixed_loopback_http(){const a=app();await a.settle();for(const url of ['javascript:alert(1)','https://evil.example','http://user:password@127.0.0.1:1','http://127.0.0.1:1/?token=private','not-a-url'])assert.equal(a.eval('localEntry('+JSON.stringify(url)+')'),null);assert.equal(a.eval("localEntry('http://127.0.0.1:17645')"),'http://127.0.0.1:17645');}
async function login_code_is_removed_after_submission(){const a=app((url,options)=>{if(url==='/api/session')return fail();if(url==='/api/login')return ok({csrf:'new-csrf'});return fallback(url);});await a.settle();a.elements['login-code'].value='ONE_TIME_SECRET';await a.eval('login()');assert.equal(a.elements['login-code'].value,'');assert(!a.elements.cards.textContent.includes('ONE_TIME_SECRET'));const login=a.calls.filter(c=>c.url==='/api/login');assert.equal(login.length,1);assert.deepEqual(login[0].body,{code:'ONE_TIME_SECRET'});assert.equal(a.elements.workspace.hidden,false);}
async function new_requests_block_while_first_submit_pending(){const pending=deferred();let posts=0;const a=app((url,options)=>{if(url==='/api/jobs'&&options.method==='POST'){posts++;return pending.promise;}return fallback(url);});await a.settle();const first=a.eval("submitCheck('desk','online')");await tick();await a.eval('refreshOverview()');await a.eval('refreshJobs()');assert.equal(a.eval('checking'),true);assert.equal(a.eval('[...actionButtons].every(b=>b.disabled)'),true);await a.eval("submitCheck('desk','offline')");assert.equal(posts,1);pending.reject(new Error('connection lost'));await first;assert.equal(posts,1);assert.equal(a.eval('checking'),false);assert.equal(a.eval('[...actionButtons].every(b=>!b.disabled)'),true);}
async function lost_logout_reply_cannot_claim_server_session_closed(){const a=app(url=>{if(url==='/api/logout')throw new Error('reply lost');return fallback(url);});await a.settle();await a.eval('logout()');assert.equal(a.elements.cards.textContent,'');assert.equal(a.elements.workspace.hidden,true);assert.match(a.elements['login-message'].textContent,/服务器未确认退出/);assert(!a.elements['login-message'].textContent.includes('已退出；'));}
const scenarios={initial_reads_only,reload_never_repeats_diagnostic,explicit_offline_uses_fixed_action,explicit_online_does_not_send_paths,history_button_only_requests_snapshot,lost_reply_is_queried_without_repost,original_job_query_is_read_only,logout_clears_sensitive_view_and_drops_late_reply,pagehide_cancels_poll_and_clears_data,acceptance_text_stays_text_and_attestations_stay_explicit,links_are_only_fixed_loopback_http,login_code_is_removed_after_submission,new_requests_block_while_first_submit_pending,lost_logout_reply_cannot_claim_server_session_closed};
scenarios[input.scenario]().then(()=>process.stdout.write('passed\n')).catch(e=>{console.error(e);process.exitCode=1;});
'''


@unittest.skipUnless(shutil.which("node"), "Node.js is required to execute delivered hub JavaScript")
class OperationsHubUITests(unittest.TestCase):
    def run_case(self, scenario):
        source = ui.render("fixture_nonce_1234567890").split('<script nonce="fixture_nonce_1234567890">', 1)[1].split("</script>", 1)[0]
        result = subprocess.run([shutil.which("node"), "-e", HARNESS],
                                input=json.dumps({"source": source, "scenario": scenario}),
                                text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr[-5000:])

    def test_initial_page_only_reads_local_overview_and_existing_jobs(self):
        self.run_case("initial_reads_only")

    def test_reload_queries_original_pending_job_without_post(self):
        self.run_case("reload_never_repeats_diagnostic")

    def test_explicit_offline_check_uses_fixed_target_and_csrf(self):
        self.run_case("explicit_offline_uses_fixed_action")

    def test_explicit_online_check_never_sends_server_path(self):
        self.run_case("explicit_online_does_not_send_paths")

    def test_upgrade_history_button_only_reads_snapshot(self):
        self.run_case("history_button_only_requests_snapshot")

    def test_lost_submission_reply_does_not_automatically_repost(self):
        self.run_case("lost_reply_is_queried_without_repost")

    def test_existing_job_lookup_never_submits_again(self):
        self.run_case("original_job_query_is_read_only")

    def test_logout_clears_view_and_ignores_late_prior_session_reply(self):
        self.run_case("logout_clears_sensitive_view_and_drops_late_reply")

    def test_pagehide_clears_view_and_pending_poll(self):
        self.run_case("pagehide_cancels_poll_and_clears_data")

    def test_markup_is_text_and_manual_evidence_remains_labelled(self):
        self.run_case("acceptance_text_stays_text_and_attestations_stay_explicit")

    def test_entry_links_refuse_external_or_credential_bearing_url(self):
        self.run_case("links_are_only_fixed_loopback_http")

    def test_login_code_cleared_and_not_rendered_after_post(self):
        self.run_case("login_code_is_removed_after_submission")

    def test_second_click_cannot_race_first_submission(self):
        self.run_case("new_requests_block_while_first_submit_pending")

    def test_lost_logout_reply_does_not_claim_server_session_was_closed(self):
        self.run_case("lost_logout_reply_cannot_claim_server_session_closed")


class HubPageStructureTests(unittest.TestCase):
    def test_page_is_self_contained_without_inline_style_attributes_or_external_assets(self):
        rendered = ui.render("fixture_nonce_1234567890")
        self.assertNotRegex(rendered, r'\b(?:src|href)="https?://')
        self.assertNotRegex(rendered, r'\bstyle="')
        self.assertNotRegex(rendered, r'\bonclick="')
        self.assertEqual(rendered.count('<script nonce="fixture_nonce_1234567890">'), 1)
        self.assertEqual(rendered.count('<style nonce="fixture_nonce_1234567890">'), 1)
        self.assertIn("只管理明确选择的目录", rendered)
        self.assertNotIn("//WORKFLOW_SCRIPT", rendered)


if __name__ == "__main__":
    unittest.main()
