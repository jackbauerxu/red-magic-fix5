'use strict';
// Opt-in real Electron acceptance against disposable loopback fixtures only.
// Playwright is an external test dependency; no browser is downloaded by this file.
const { _electron } = require(process.env.RED_MAGIC_PLAYWRIGHT_MODULE || 'playwright');
const http=require('node:http');const assert=require('node:assert/strict');const fs=require('node:fs');
const executablePath=process.env.RED_MAGIC_ELECTRON;
const reportPath=process.env.RED_MAGIC_DESKTOP_REPORT;
if(!executablePath || !reportPath) throw new Error('Set RED_MAGIC_ELECTRON and RED_MAGIC_DESKTOP_REPORT explicitly.');
const headlessArgs=process.platform==='linux'?['--ozone-platform=headless']:[];
const {createHash}=require('node:crypto');const path=require('node:path');
const report={schema:1,product:'Red Magic',version:require('./package.json').version,electron_version:null,platform:'linux-x64',chromium_sandbox_requested:true,ozone_platform:'headless',real_customer:false,model_called:false,proxy_core_started:false,system_proxy_modified:false,routing_native_dialog_choices:'controlled-test-responses',checks:[],status:'running'};
report.test_harness_sha256=createHash('sha256').update(fs.readFileSync(__filename)).digest('hex');
const tick=()=>new Promise(resolve=>setTimeout(resolve,100));
(async()=>{
 let app,server,sink,proxyServer,fixtureDirectory,appData,page,expectedRouting,proxyConfig,proxyBase,proxyOrigin;let sinkHits=0,proxyReloads=0;
 try{
  appData=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'red-magic-electron-appdata-'));
  const launch=extra=>_electron.launch({executablePath,args:[...headlessArgs,...extra],env:{...process.env,XDG_CONFIG_HOME:appData},chromiumSandbox:true,timeout:20000});
  app=await launch([]);
  page=await app.firstWindow({timeout:20000});
  const identity=await app.evaluate(({app})=>({version:app.getVersion(),electron:process.versions.electron,source:app.getAppPath()}));
  report.version=identity.version;report.electron_version=identity.electron;report.platform=process.platform+'-'+process.arch;
  report.packaged_source_sha256={};
  for(const name of ['package.json','main.cjs','policy.cjs','preload.cjs','welcome.html','welcome.js','welcome.css','routing.cjs','routing_storage.cjs','mihomo.cjs','claude-routing-preset.json','windows_fs.cjs','windows_fs_helper.exe','windows_fs_helper.sha256.json','personal_runtime.cjs']) { report.packaged_source_sha256[name]=createHash('sha256').update(fs.readFileSync(path.join(identity.source,name))).digest('hex'); }
  const {parseFragment}=require(path.join(identity.source,'routing.cjs'));
  await page.locator('#routing-tab').click();
  await page.locator('#routing-count').filter({hasText:'本次选中 42 条'}).waitFor();
  assert.equal(await page.locator('#routing-main-list li').count(),36);assert.equal(await page.locator('#routing-shared-list li').count(),6);
  await page.locator('.routing-details > summary').filter({hasText:'规则清单'}).click();
  await page.locator('#routing-shared-list li').last().waitFor({state:'visible'});
  assert.match(await page.locator('#routing-shared-list li').last().innerText(),/cdn\.usefathom\.com/);
  assert.equal(await page.locator('#routing-output').inputValue(),'');assert.equal(await page.locator('#routing-export').isDisabled(),true);
  assert.equal(await page.locator('#routing-stage').innerText(),'已载入规则库');
  assert.match(await page.locator('.routing-boundary').innerText(),/实际代理状态以核验结果为准/);
  report.checks.push('routing_builtin_36_plus_6_and_honest_unapplied_state');
  await page.locator('#routing-policy').fill('固定出口 🚀');await page.locator('#routing-shared').uncheck();await page.locator('#routing-generate').click();
  await page.locator('#routing-stage').filter({hasText:'已生成配置'}).waitFor();
  let fragment=await page.locator('#routing-output').inputValue();assert.equal(parseFragment(fragment).rules.length,36);assert.equal(parseFragment(fragment).policy,'固定出口 🚀');
  await page.locator('#routing-shared').check();assert.equal(await page.locator('#routing-export').isDisabled(),true);
  await page.locator('#routing-generate').click();await page.locator('#routing-stage').filter({hasText:'已生成配置'}).waitFor();
  await page.locator('#routing-format').selectOption('shadowrocket');fragment=await page.locator('#routing-output').inputValue();
  assert.equal(parseFragment(fragment).rules.length,42);assert.equal(parseFragment(fragment).policy,'固定出口 🚀');
  await page.locator('#routing-copy').click();await page.locator('#routing-status').filter({hasText:'已复制生成片段'}).waitFor();
  assert.equal(await app.evaluate(({clipboard})=>clipboard.readText()),fragment);
  report.checks.push('routing_uniform_policy_shared_toggle_both_formats_and_clipboard');
  const beforeImport=await page.evaluate(async()=>window.redMagic.routingState());
  await app.evaluate(({dialog})=>{dialog.showOpenDialog=async()=>({canceled:true,filePaths:[]});});
  await page.locator('#routing-import').click();await page.locator('#routing-status').filter({hasText:'已取消'}).waitFor();
  assert.deepEqual(await page.evaluate(async()=>window.redMagic.routingState()),beforeImport);
  fixtureDirectory=fs.mkdtempSync(path.join(require('node:os').tmpdir(),'red-magic-electron-routing-'));
  const invalidFile=path.join(fixtureDirectory,'invalid.yaml'),validFile=path.join(fixtureDirectory,'rules.conf'),exportFile=path.join(fixtureDirectory,'new.conf');
  fs.writeFileSync(invalidFile,'proxies:\n  - password: PRIVATE_FIXTURE_SECRET\n');
  fs.writeFileSync(validFile,'[Rule]\nDOMAIN-SUFFIX,example.com,Imported 🚀\nDOMAIN-SUFFIX,cdn.usefathom.com,Imported 🚀\n');
  await app.evaluate(({dialog},file)=>{dialog.showOpenDialog=async()=>({canceled:false,filePaths:[file]});},invalidFile);
  await page.locator('#routing-import').click();await page.locator('#routing-status').filter({hasText:'片段必须以'}).waitFor();
  assert.deepEqual(await page.evaluate(async()=>window.redMagic.routingState()),beforeImport);
  assert.ok(!(await page.locator('#routing-status').innerText()).includes('PRIVATE_FIXTURE_SECRET'));
  await app.evaluate(({dialog},file)=>{dialog.showOpenDialog=async()=>({canceled:false,filePaths:[file]});},validFile);
  await page.locator('#routing-import').click();await page.locator('#routing-status').filter({hasText:'已载入完整校验通过'}).waitFor();
  assert.equal(await page.locator('#routing-policy').inputValue(),'Imported 🚀');assert.equal(await page.locator('#routing-output').inputValue(),'');
  assert.equal(await page.locator('#routing-export').isDisabled(),true);await page.locator('#routing-generate').click();
  await page.locator('#routing-stage').filter({hasText:'已生成配置'}).waitFor();fragment=await page.locator('#routing-output').inputValue();
  assert.equal(parseFragment(fragment).rules.length,2);
  report.checks.push('routing_import_cancel_invalid_and_valid_rules_preserve_boundaries');
  await app.evaluate(({dialog})=>{dialog.showSaveDialog=async()=>({canceled:true});});
  await page.locator('#routing-export').click();await page.locator('#routing-status').filter({hasText:'已取消'}).waitFor();assert.equal(fs.existsSync(exportFile),false);
  await app.evaluate(({dialog},file)=>{dialog.showSaveDialog=async()=>({canceled:false,filePath:file});},exportFile);
  await page.locator('#routing-export').click();await page.locator('#routing-status').filter({hasText:'已保存新的独立片段'}).waitFor();
  assert.equal(fs.readFileSync(exportFile,'utf8'),fragment);assert.equal(fs.statSync(exportFile).mode & 0o777,0o600);
  await page.locator('#routing-export').click();await page.locator('#routing-status').filter({hasText:'已有代理配置不会被覆盖'}).waitFor();assert.equal(fs.readFileSync(exportFile,'utf8'),fragment);
  await page.locator('#routing-reset').click();await page.locator('#routing-status').filter({hasText:'已恢复内置'}).waitFor();assert.equal(await page.locator('#routing-main-list li').count(),36);
  await page.locator('#routing-undo').click();await page.locator('#routing-status').filter({hasText:'已撤回上次更改'}).waitFor();assert.equal(await page.locator('#routing-main-list li').count(),1);
  report.checks.push('routing_exclusive_export_cancel_reset_and_undo');
  await page.locator('#routing-reset').click();await page.locator('#routing-status').filter({hasText:'已恢复内置'}).waitFor();
  await page.locator('#routing-policy').fill('Claude');await page.locator('#routing-generate').click();
  await page.locator('#routing-stage').filter({hasText:'已生成配置'}).waitFor();
  expectedRouting=(await page.evaluate(async()=>window.redMagic.routingState())).state;
  assert.equal(expectedRouting.persisted,true);assert.equal(expectedRouting.selectedCount,42);
  const {parseConfig}=require(path.join(identity.source,'mihomo.cjs'));
  let activeRules=[{type:'MATCH',payload:'',proxy:'DIRECT'}];
  const proxyToken='SYNTHETIC_GUI_CONTROLLER_SECRET';
  proxyConfig=path.join(fixtureDirectory,'active.yaml');
  proxyServer=http.createServer((q,r)=>{
    if(q.headers.authorization!=='Bearer '+proxyToken){r.writeHead(401);r.end();return;}
    if(q.method==='PUT'&&q.url==='/configs?force=true'){
      let raw='';q.on('data',chunk=>raw+=chunk);q.on('end',()=>{
        const body=JSON.parse(raw);assert.equal(body.path,proxyConfig);proxyReloads++;
        activeRules=parseConfig(fs.readFileSync(proxyConfig)).rules.map(value=>{const parts=value.split(',');return {type:parts[0],payload:parts[0]==='MATCH'?'':parts[1],proxy:parts[0]==='MATCH'?parts[1]:parts[2]};});r.writeHead(204);r.end();});return;
    }
    const data={'/version':{meta:true,version:'controlled-electron-http-fixture'},'/configs':{mode:'rule','mixed-port':17879,'allow-lan':false,ipv6:false,tun:{enable:false}},
      '/proxies':{proxies:{Claude:{type:'Selector',now:'Fixed',all:['Fixed']},Fixed:{type:'Shadowsocks'}}},'/rules':{rules:activeRules},
      '/connections':{connections:[{rule:'DomainSuffix',rulePayload:'claude.ai',chains:['Fixed','Claude'],metadata:{host:'SYNTHETIC_PRIVATE_HOST'}}]}}[q.url];
    r.writeHead(data?200:404,{'Content-Type':'application/json'});r.end(JSON.stringify(data||{}));
  });
  await new Promise(resolve=>proxyServer.listen(0,'127.0.0.1',resolve));proxyOrigin='http://127.0.0.1:'+proxyServer.address().port;
  proxyBase=`mode: rule\nexternal-controller: ${new URL(proxyOrigin).host}\nsecret: ${proxyToken}\nmixed-port: 17879\nallow-lan: false\nipv6: false\ntun:\n  enable: false\nrules:\n  - MATCH,DIRECT\n`;
  fs.writeFileSync(proxyConfig,proxyBase,{mode:0o600});
  await app.evaluate(({dialog},file)=>{dialog.showOpenDialog=async()=>({canceled:false,filePaths:[file]});dialog.showMessageBox=async()=>({response:1});},proxyConfig);
  await page.locator('#proxy-controller').fill(proxyOrigin);await page.locator('#proxy-secret').fill(proxyToken);
  await page.locator('#proxy-preview').click();await page.locator('#proxy-status').filter({hasText:'活动配置与内核已核对'}).waitFor();
  assert.equal(proxyReloads,0);assert.equal(fs.readFileSync(proxyConfig,'utf8'),proxyBase);
  await page.locator('#proxy-apply').click();await page.locator('#proxy-status').filter({hasText:'已写入活动配置'}).waitFor();
  assert.equal(proxyReloads,1);assert.equal(parseConfig(fs.readFileSync(proxyConfig)).rules.length,43);
  await page.locator('#proxy-query').click();await page.locator('#proxy-status').filter({hasText:'已查询现有事务'}).waitFor();assert.equal(proxyReloads,1);
  await page.locator('#proxy-observe').click();await page.locator('#proxy-status').filter({hasText:'已读取当前活动连接'}).waitFor();
  assert.match(await page.locator('#proxy-state').innerText(),/当前观察到 1 条规则命中/u);
  assert.ok(!(await page.locator('#proxy-state').innerText()).includes('SYNTHETIC_PRIVATE_HOST'));
  const privateState=fs.readFileSync(path.join(appData,'RedMagicRouting','routing-state.json'),'utf8');assert.ok(!privateState.includes(proxyToken));
  report.checks.push('routing_real_gui_preview_apply_query_observe_against_synthetic_http_controller');
  await page.locator('#workspace-tab').click();
  assert.equal(await page.locator('#workspace-panel h1').innerText(),'连接你的工作区');
  await page.locator('#workspace-url').fill('http://127.0.0.1:17877');
  await page.locator('#connect-button').click();
  await page.locator('#status').filter({hasText:'必须使用 HTTPS'}).waitFor();
  assert.equal(app.windows().length,1);report.checks.push('default_http_connection_refused');
  await app.close();app=null;
  sink=http.createServer((q,r)=>{sinkHits++;r.writeHead(200,{'Content-Type':'text/plain','Access-Control-Allow-Origin':'*'});r.end('unexpected');});
  await new Promise(r=>sink.listen(0,'127.0.0.1',r));
  const sinkUrl='http://127.0.0.1:'+sink.address().port;
  server=http.createServer((q,r)=>{r.writeHead(200,{'Content-Type':'text/html;charset=utf-8'});r.end('<!doctype html><html><head><title>Controlled workspace fixture</title></head><body><h1>Controlled workspace fixture</h1><a id="escape" href="'+sinkUrl+'/escape">cross origin</a><script>window.fixture=true</script></body></html>');});
  await new Promise(r=>server.listen(0,'127.0.0.1',r));
  const origin='http://127.0.0.1:'+server.address().port;
  app=await launch(['--red-magic-allow-loopback']);
  page=await app.firstWindow({timeout:20000});
  const freshRouting=await page.evaluate(async()=>window.redMagic.routingState());
  assert.deepEqual(freshRouting.state,expectedRouting);
  const historicalProxy=await page.evaluate(async()=>window.redMagic.proxyState());assert.equal(historicalProxy.proxy.transaction.runtimeRulesVerified,false);assert.equal(proxyReloads,1);
  await page.locator('#routing-tab').click();await page.locator('#proxy-secret').fill('SYNTHETIC_GUI_CONTROLLER_SECRET');
  await page.locator('#proxy-query').click();await page.locator('#proxy-status').filter({hasText:'已查询现有事务'}).waitFor();assert.equal(proxyReloads,1);
  await app.evaluate(({dialog})=>{dialog.showMessageBox=async()=>({response:1});});
  await page.locator('#proxy-restore').click();await page.locator('#proxy-status').filter({hasText:'已核实恢复原配置'}).waitFor();assert.equal(proxyReloads,2);assert.equal(fs.readFileSync(proxyConfig,'utf8'),proxyBase);
  report.checks.push('routing_preferences_persist_across_real_restart_without_credentials_or_mutation_replay');
  report.checks.push('routing_restore_previous_config_after_real_restart_with_verified_controller_readback');
  await page.locator('#workspace-tab').click();
  await page.locator('#development').waitFor({state:'visible'});
  await page.locator('#workspace-url').fill(origin);
  const newPage=app.waitForEvent('window');await page.locator('#connect-button').click();
  let remote=await newPage;await remote.locator('h1').waitFor();
  assert.deepEqual(await remote.evaluate(()=>({node:typeof require,process:typeof process,bridge:typeof window.redMagic})),{node:'undefined',process:'undefined',bridge:'undefined'});
  report.checks.push('remote_node_process_and_native_bridge_absent');
  const prefs=await app.evaluate(({BrowserWindow})=>BrowserWindow.getAllWindows().filter(w=>w.webContents.getURL().startsWith('http://127.0.0.1')).map(w=>{const p=w.webContents.getLastWebPreferences();return {sandbox:p.sandbox,contextIsolation:p.contextIsolation,nodeIntegration:p.nodeIntegration,preload:p.preload||null,persistentStoragePath:w.webContents.session.getStoragePath(),devTools:p.devTools};}));
  assert.equal(prefs.length,1);assert.equal(prefs[0].sandbox,true);assert.equal(prefs[0].contextIsolation,true);assert.equal(prefs[0].nodeIntegration,false);assert.equal(prefs[0].preload,null);assert.equal(prefs[0].persistentStoragePath,null);report.runtime_preferences=prefs[0];report.checks.push('actual_sandbox_and_isolated_in_memory_session');
  assert.equal(await remote.evaluate(()=>window.open('/popup')===null),true);report.checks.push('new_window_refused');
  await remote.locator('#escape').click({noWaitAfter:true});await tick();assert.equal(remote.url(),origin+'/');assert.equal(sinkHits,0);report.checks.push('cross_origin_navigation_refused');
  assert.equal(await remote.evaluate(async url=>{try{await fetch(url+'/leak');return false;}catch{return true;}},sinkUrl),true);assert.equal(sinkHits,0);report.checks.push('cross_origin_network_refused');
  await remote.evaluate(()=>{localStorage.setItem('fixture-token','not-a-real-token');document.cookie='fixture=temporary';});
  assert.equal(await remote.evaluate(()=>localStorage.getItem('fixture-token')),'not-a-real-token');
  await remote.close();await tick();
  await page.locator('#connect-button').waitFor({state:'visible'});
  const nextPage=app.waitForEvent('window');await page.locator('#connect-button').click();remote=await nextPage;await remote.locator('h1').waitFor();
  assert.deepEqual(await remote.evaluate(()=>({cookie:document.cookie,token:localStorage.getItem('fixture-token')})),{cookie:'',token:null});report.checks.push('disconnect_and_reconnect_clear_cookie_and_storage');
  await remote.close();await tick();if(process.env.RED_MAGIC_DESKTOP_SCREENSHOT){await page.locator('#routing-tab').click();await page.locator('#routing-policy').fill('Claude-固定节点');await page.locator('#routing-generate').click();await page.locator('#routing-stage').filter({hasText:'已生成配置'}).waitFor();await page.screenshot({path:process.env.RED_MAGIC_DESKTOP_SCREENSHOT,fullPage:true});}
  report.status='passed';
 }catch(error){
  report.status='failed';report.error=String(error).slice(0,10000);process.exitCode=1;
  if(page && !page.isClosed()){
   const failureImage=path.join(path.dirname(reportPath),path.basename(reportPath,'.json')+'-failed.png');
   try{await page.screenshot({path:failureImage,fullPage:true,timeout:5000});report.failure_screenshot=failureImage;}
   catch{report.failure_screenshot_unavailable=true;}
  }
 }
 finally{
  if(app)await app.close();if(server)await new Promise(r=>server.close(r));if(sink)await new Promise(r=>sink.close(r));if(proxyServer)await new Promise(r=>proxyServer.close(r));
  if(fixtureDirectory)fs.rmSync(fixtureDirectory,{recursive:true,force:true});
  if(appData)fs.rmSync(appData,{recursive:true,force:true});
  report.synthetic_proxy_reload_count=proxyReloads;report.actual_mihomo_core_tested=false;report.public_exit_ip_verified=false;
  report.cross_origin_server_hits=sinkHits;
  fs.writeFileSync(reportPath,JSON.stringify(report,null,2)+'\n');console.log(JSON.stringify({status:report.status,checks:report.checks,preferences:report.runtime_preferences,error:report.error}));
 }
})();
