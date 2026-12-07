"""Opt-in real Electron browser acceptance of the delivered central portal.

RED_MAGIC_TEST_ELECTRON must point to an already supplied official Electron
runtime extracted from its unmodified archive (without resources/app or app.asar);
RED_MAGIC_PLAYWRIGHT_MODULE points to an installed Node Playwright
module. This suite never downloads dependencies or weakens Chromium sandboxing.
RED_MAGIC_TEST_ELECTRON_QA optionally saves private synthetic screenshots and a
source-bound report. These checks run the real HTTP server, encrypted store,
page, CSP, sessions and policy writes. They do not run the desktop launcher,
model/provider calls, notification delivery or a production deployment.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest

from tests.test_audit_transcript_http import TranscriptHTTPFixture, transcript_end, transcript_record


ELECTRON = os.environ.get("RED_MAGIC_TEST_ELECTRON", "")
PLAYWRIGHT = os.environ.get("RED_MAGIC_PLAYWRIGHT_MODULE", "")
NODE = shutil.which("node")
ENABLED = bool(ELECTRON and Path(ELECTRON).is_file() and PLAYWRIGHT and Path(PLAYWRIGHT).exists() and NODE)

MAIN = r'''
'use strict';
const {app,BrowserWindow}=require('electron');
app.setPath('userData',process.env.RED_MAGIC_PORTAL_TEST_PROFILE);
app.whenReady().then(()=>{
 const win=new BrowserWindow({width:1180,height:900,minWidth:760,minHeight:600,show:false,
  webPreferences:{nodeIntegration:false,contextIsolation:true,sandbox:true,webSecurity:true}});
 win.once('ready-to-show',()=>win.show());
 win.loadURL(process.env.RED_MAGIC_PORTAL_TEST_ORIGIN);
});
app.on('window-all-closed',()=>app.quit());
'''

RUNNER = r'''
'use strict';
const fs=require('node:fs'),path=require('node:path'),assert=require('node:assert/strict');
const input=JSON.parse(fs.readFileSync(0,'utf8'));
const {_electron}=require(input.playwright);const {expect}=require(path.join(input.playwright,'test'));
const report={schema:1,status:'running',started_at:new Date().toISOString(),center_origin:input.origin,scope:'real-central-portal-synthetic-data',chromium_sandbox_requested:true,
 source_sha256:input.source_sha256,test_harness_sha256:input.test_harness_sha256,runtime_binary_sha256:input.runtime_binary_sha256,model_called:false,external_notification_sent:false,public_proxy_verified:false,checks:[]};
let app,page;const errors=[];const received=[];
const mark=name=>report.checks.push({name,status:'passed'});
async function screen(name){if(input.qa&&page)await page.screenshot({path:path.join(input.qa,name+'.png'),fullPage:false});}
(async()=>{
 app=await _electron.launch({executablePath:input.electron,args:[input.main,'--ozone-platform=headless'],chromiumSandbox:true,
  env:{...process.env,RED_MAGIC_PORTAL_TEST_ORIGIN:input.origin,RED_MAGIC_PORTAL_TEST_PROFILE:input.profile},timeout:25000});
 page=await app.firstWindow();await page.setViewportSize({width:1180,height:900});page.on('pageerror',error=>errors.push(error.message));page.on('request',request=>received.push(new URL(request.url()).pathname));
 const runtime=await app.evaluate(({app,BrowserWindow})=>{const pref=BrowserWindow.getAllWindows()[0].webContents.getLastWebPreferences();return{electron:process.versions.electron,no_sandbox_switch:app.commandLine.hasSwitch('no-sandbox'),sandbox:pref.sandbox,nodeIntegration:pref.nodeIntegration,contextIsolation:pref.contextIsolation};});
 assert.equal(runtime.sandbox,true);assert.equal(runtime.no_sandbox_switch,false);assert.equal(runtime.nodeIntegration,false);assert.equal(runtime.contextIsolation,true);report.runtime=runtime;
 await page.locator('#login').waitFor({state:'visible'});await page.locator('#token').fill(input.admin_token);await page.locator('#login-form button').click();
 await expect(page.locator('#transcript-sessions')).toContainText('session-browser');
 await expect(page.locator('#transcript-center-address')).toContainText(input.origin);await expect(page.locator('#transcript-center-state')).toContainText('远程入口未配置');
 await expect(page.locator('#transcript-capture-state')).toContainText('已收到');assert.ok(!received.some(route=>route.includes('/api/transcripts/entries/')||route==='/api/transcripts/sessions/session-browser'));
 await page.locator('#transcripts-card').evaluate(element=>element.scrollIntoView({block:'start'}));await screen('Transcript-Portal-Admin');mark('authenticated_center_and_metadata_only');
 await page.locator('#transcript-sessions button').click();await expect(page.locator('#transcript-dialog')).toBeVisible();
 await expect(page.locator('#transcript-entries')).toContainText('助手输出');await expect(page.locator('#transcript-entries')).toContainText('<img src=x');
 assert.equal(await page.locator('#transcript-dialog img').count(),0);assert.equal(await page.evaluate(()=>window.__transcriptExecuted),undefined);
 assert.ok(!(await page.locator('#transcript-entries').innerText()).includes(input.secret));
 const assistant=page.locator('#transcript-entries article').filter({hasText:'<img src=x'}).first();await assistant.locator('button').click();
 await expect(assistant).toContainText(input.secret);assert.ok(received.some(route=>route.includes('/api/transcripts/entries/')));
 await screen('Transcript-Portal-Conversation');mark('bidirectional_content_original_click_and_no_html_execution');
 await page.locator('#transcript-next').click();await expect(page.locator('#transcript-entries')).toContainText('browser-fragment-052');
 await expect(page.locator('#transcript-next')).toBeHidden();await expect(page.locator('#transcript-runs')).toContainText('可见事件链完整');
 await page.locator('#transcript-close').click();await expect(page.locator('#transcript-entries')).toHaveText('');mark('global_cursor_pagination_and_close_clears_body');
 await page.locator('#transcript-review-panel > summary').click();await page.locator('#transcript-review-add').click();
 const rule=page.locator('.transcript-review-rule').last();await rule.locator('input[type=text]').nth(0).fill('browser_test');await rule.locator('input[type=text]').nth(1).fill('浏览器测试规则');await rule.locator('textarea').fill('BROWSER_REVIEW_LITERAL');
 await page.locator('#transcript-review-save').click();await expect(page.locator('#transcript-review-message')).toContainText('检查策略已保存');
 await expect(page.locator('#transcript-review-version')).toContainText('版本 1');
 const saved=await page.evaluate(async()=>{const response=await fetch('/api/transcripts/review-policy');return response.json();});assert.equal(saved.result.settings.rules[0].id,'browser_test');
 assert.ok(saved.result.settings.rules[0].roles.includes('user'));mark('real_csrf_policy_write_and_readback');
 await page.locator('#logout').click();await expect(page.locator('#login')).toBeVisible();await expect(page.locator('#transcript-review-rules')).toHaveText('');
 await page.locator('#token').fill(input.customer_token);await page.locator('#login-form button').click();await expect(page.locator('#customer-policy')).toBeVisible();await expect(page.locator('#transcripts-card')).toBeHidden();await expect(page.locator('#events-card')).toBeHidden();for(const route of ['/api/events','/api/transcripts/status','/api/transcripts/sessions']){const status=await page.evaluate(async r=>(await fetch(r)).status,route);assert.equal(status,403);}
 await expect(page.locator('#transcript-review-panel')).toBeHidden();await expect(page.locator('#transcript-semantic-panel')).toBeHidden();
 const forbidden=await page.evaluate(async()=>{const response=await fetch('/api/transcripts/review-policy');return response.status;});assert.equal(forbidden,403);
 await page.setViewportSize({width:390,height:844});await page.locator('#customer-policy').evaluate(element=>element.scrollIntoView({block:'start'}));
 assert.equal(await page.evaluate(()=>document.documentElement.scrollWidth>window.innerWidth+1),false);
 await screen('Transcript-Portal-Customer-Narrow');mark('customer_scope_logout_and_narrow_layout');
 await page.locator('#logout').click();await expect(page.locator('#login')).toBeVisible();assert.equal(errors.length,0,errors.join('\n'));
 report.status='passed';
})().catch(async error=>{report.status='failed';report.failure=String(error.stack||error);try{await screen('Transcript-Portal-Failed');}catch{};process.exitCode=1;}).finally(async()=>{
 if(app)await app.close();report.finished_at=new Date().toISOString();if(input.qa)fs.writeFileSync(path.join(input.qa,'Transcript-Portal-QA.json'),JSON.stringify(report,null,2)+'\n',{mode:0o600});
 process.stdout.write(JSON.stringify(report)+'\n');
});
'''


@unittest.skipUnless(ENABLED, "Optional real central-portal browser acceptance: set RED_MAGIC_TEST_ELECTRON and RED_MAGIC_PLAYWRIGHT_MODULE; no browser is downloaded.")
class AuditTranscriptBrowserTests(TranscriptHTTPFixture):
    def test_real_authenticated_bidirectional_portal_and_review_controls(self):
        runtime_resources = Path(ELECTRON).parent / "resources"
        self.assertFalse((runtime_resources / "app").exists() or (runtime_resources / "app.asar").exists(),
                         "Use the unbundled official Electron archive; packaged launchers have their own acceptance script.")
        run_id = self.begin_run("browser", session="session-browser")
        first = transcript_record(run_id, 1, None, "message.user", session="session-browser",
                                  text="请完整展示双向对话。", admission_event_id=run_id)
        secret = "sk-ant-" + "B" * 32
        second = transcript_record(run_id, 2, first["entry_id"], "text.delta", session="session-browser",
            text='<img src=x onerror="window.__transcriptExecuted=true"> 合成凭据 ' + secret, messageId="answer")
        rows = [first, second]
        for number in range(3, 53):
            rows.append(transcript_record(run_id, number, rows[-1]["entry_id"], "text.delta",
                session="session-browser", text="browser-fragment-" + str(number).zfill(3), messageId="answer"))
        rows.append(transcript_end(rows))
        for start in range(0, len(rows), 16):
            code, data, _ = self.post_records(rows[start:start + 16])
            self.assertEqual(code, 200, data)
        code, data, _ = self.request("POST", "/v1/events/" + run_id + "/finish", {"status": "completed"}, bearer=self.alice["ingest_token"])
        self.assertEqual(code, 200, data)
        root = Path(self.temp.name)
        main = root / "portal-browser.cjs"
        main.write_text(MAIN)
        profile = root / "browser-profile"
        qa = os.environ.get("RED_MAGIC_TEST_ELECTRON_QA")
        if qa:
            Path(qa).mkdir(mode=0o700, parents=True, exist_ok=True)
        source = Path(__file__).resolve().parents[1]
        source_sha = {name: hashlib.sha256((source / name).read_bytes()).hexdigest() for name in (
            "provisioning/audit_service.py", "provisioning/audit_ui.py", "provisioning/audit_transcript_ui.py",
            "provisioning/audit_backup_ui.py", "provisioning/message_audit.py", "provisioning/audit_transcripts.py",
            "provisioning/audit_content_review.py", "provisioning/audit_semantic_review.py")}
        harness_sha = {name: hashlib.sha256((source / name).read_bytes()).hexdigest() for name in (
            "tests/test_audit_transcript_browser.py", "tests/test_audit_transcript_http.py", "tests/test_audit_service.py")}
        result = subprocess.run([NODE, "-e", RUNNER], input=json.dumps({"electron": ELECTRON,
            "playwright": PLAYWRIGHT, "main": str(main), "profile": str(profile), "origin": self.server.origin,
            "admin_token": self.admin_token, "customer_token": self.alice["customer_token"], "secret": secret,
            "source_sha256": source_sha, "test_harness_sha256": harness_sha, "runtime_binary_sha256": hashlib.sha256(Path(ELECTRON).read_bytes()).hexdigest(), "qa": qa}), text=True, capture_output=True, timeout=120)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report["status"], "passed")
        self.assertEqual({row["name"] for row in report["checks"]}, {
            "authenticated_center_and_metadata_only", "bidirectional_content_original_click_and_no_html_execution",
            "global_cursor_pagination_and_close_clears_body", "real_csrf_policy_write_and_readback",
            "customer_scope_logout_and_narrow_layout"})
        self.assertTrue(all(row["status"] == "passed" for row in report["checks"]))
        self.assertTrue(report["runtime"]["sandbox"])
        self.assertEqual(self.store.review_policy(self.admin)["settings"]["rules"][0]["id"], "browser_test")


if __name__ == "__main__":
    unittest.main()
