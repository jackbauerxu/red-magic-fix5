"""Pinned real upstream server/WebSocket and NativeInput integration, with scripted model simulation.

Use the same source verified by validate_desk_build. No Anthropic request is made.
"""
import json
import os
from pathlib import Path
import shutil
import subprocess
import unittest
from integrations import cc_desk
from provisioning.common import private_dir,write_private,write_json
from tests.test_audit_service import AuditFixture


def upstream_source():
    explicit=os.environ.get('CGK_TEST_TRANSCRIPT_SOURCE')
    if explicit:
        return Path(explicit)
    report=os.environ.get('CGK_TEST_DESK_BUILD_REPORT')
    return Path(report).parent/'source' if report else None


@unittest.skipUnless(shutil.which('node') and upstream_source(), 'a built, pinned Desk source is required for the real upstream capture test')
class DeskTranscriptUpstreamTests(AuditFixture):
    def script(self,body, *, native_fixture=False):
        source=upstream_source()
        for actual,canonical in [('red-magic-audit.mjs','red_magic_audit.mjs'),('red_magic_transcript.mjs','red_magic_transcript.mjs'),('red_magic_attachment.mjs','red_magic_attachment.mjs')]:
            self.assertEqual((source/'apps/server/src'/actual).read_bytes(),(cc_desk.RESOURCE/canonical).read_bytes(), 'real source capture module must match this release')
        self.login();self.agree()
        root=private_dir(Path(self.temp.name)/'workspace');data=private_dir(root/'data')
        outbox=private_dir(root/'outbox');queue=private_dir(root/'transcript-outbox')
        key=root/'transcript.key';write_private(key,bytes(range(32)))
        config={'schema':1,'audit_url':self.server.origin,'customer_id':'alice','binding_id':'desk-alice','ingest_token':self.alice['ingest_token'],
                'outbox':str(outbox),'transcript_outbox':str(queue),'transcript_key_file':str(key)}
        configfile=root/'audit.json';write_json(configfile,config)
        script="import assert from 'node:assert/strict';\nimport {randomUUID} from 'node:crypto';\n"
        for names,relative in [("{createProxyServer}",'apps/server/src/server.ts'),('{NativeInput}','apps/server/src/native-input.ts'),
                               ('{PROTOCOL_VERSION}','packages/protocol/src/index.ts'),('{WebSocket}','node_modules/ws/wrapper.mjs'),
                               ('{inspectTranscriptJournal}','apps/server/src/red_magic_transcript.mjs'),('{readAttachment}','apps/server/src/red_magic_attachment.mjs')]:
            if native_fixture and names == '{createProxyServer}': continue
            script+='import '+names+' from '+json.dumps((source/relative).as_uri())+';\n'
        script+='const config='+json.dumps(config)+'; const dataDir='+json.dumps(str(data))+';\n'
        if native_fixture:
            script += 'import {mock} from "node:test";\nconst nativeExports=await import('+json.dumps((source/'apps/server/src/claude.ts').as_uri())+');\n'
            script += 'const receivedNativeMessages=[];let nativeRuns=0;\nmock.module('+json.dumps((source/'apps/server/src/claude.ts').as_uri())+''', {namedExports:{...nativeExports,
              runClaude:async(_options,run)=>{nativeRuns++;for await(const message of run.input.stream()){
                receivedNativeMessages.push(message);run.input.observe({type:'assistant',user_message_uuid:message.uuid});
                run.emit({type:'text.delta',messageId:randomUUID(),text:'fixture reply '+receivedNativeMessages.length});
                if(receivedNativeMessages.length===2)break;
              }return 'completed';}}});
'''
            script += 'const {createProxyServer}=await import('+json.dumps((source/'apps/server/src/server.ts').as_uri())+');\n'
        script+=body
        isolated_home=private_dir(root/'home')
        env={key:os.environ[key] for key in ('PATH','LANG','LC_ALL','LD_LIBRARY_PATH') if key in os.environ}
        env.update({'RED_MAGIC_AUDIT_CONFIG':str(configfile),'HOME':str(isolated_home),'CLAUDE_CONFIG_DIR':str(isolated_home/'.claude')})
        arguments=['node',*(['--experimental-test-module-mocks'] if native_fixture else []),'--input-type=module','-e',script]
        result=subprocess.run(arguments,cwd=source,env=env,capture_output=True,text=True,timeout=45)
        self.assertEqual(result.returncode,0,result.stderr[-6000:])
        return json.loads(result.stdout.strip().splitlines()[-1])

    def test_real_websocket_fragments_tools_approval_and_durable_outage(self):
        result=self.script(r'''
        const originalFetch=globalThis.fetch;let offlineOutputs=true,closed=false;
        globalThis.fetch=async(url,options)=>{
          if(offlineOutputs&&String(url).endsWith('/v1/transcripts')&&JSON.parse(options.body).records.some(r=>!['message.user','run.status'].includes(r.kind)))throw new Error('fixture outage');
          return originalFetch(url,options);
        };
        const token='fixture-'+randomUUID(),server=createProxyServer({token,dataDir,host:'127.0.0.1',stepMs:1});
        const url=await server.listen(0),socket=new WebSocket(url.replace('http','ws')+'/ws');
        const messages=[];socket.on('message',raw=>messages.push(JSON.parse(raw.toString())));
        const wait=async(predicate)=>{const deadline=Date.now()+15000;while(Date.now()<deadline){const i=messages.findIndex(predicate);if(i>=0)return messages.splice(i,1)[0];await new Promise(r=>setTimeout(r,5));}throw new Error('fixture wait timed out');};
        const request=async(command)=>{const requestId=randomUUID();socket.send(JSON.stringify({...command,requestId}));const value=await wait(m=>m.type==='response'&&m.requestId===requestId);assert.equal(value.ok,true,JSON.stringify(value));return value;};
        try{
          await new Promise((resolve,reject)=>{socket.once('open',resolve);socket.once('error',reject);});
          socket.send(JSON.stringify({type:'auth',token,protocolVersion:PROTOCOL_VERSION,deviceName:'fixture'}));socket.send(JSON.stringify({type:'device',id:randomUUID()}));
          assert.equal((await wait(m=>m.type==='ready')).type,'ready');
          const created=await request({type:'session.create',title:'Visible capture fixture',projectPath:'D:\\fixture'});
          const sessionId=created.sessionId;
          const attachment=await readAttachment(new File(['附件真实字节'],'notes.txt',{type:'text/plain'}));
          await request({type:'message.send',sessionId,text:'执行离线工具示例',scenario:'tool',attachment});
          const fragment=await wait(m=>m.type==='session.fragment'&&m.payload.type==='text.delta');
          assert.ok(fragment.payload.text.length);const local=inspectTranscriptJournal(config);assert.ok(local.pending>0);assert.equal(local.network_probed,false);
          const approval=await wait(m=>m.type==='session.event'&&m.event.payload.type==='approval.requested');
          offlineOutputs=false;
          await request({type:'approval.reply',sessionId,runId:approval.event.runId,approvalId:approval.event.payload.approvalId,allowed:true});
          await wait(m=>m.type==='session.event'&&m.event.payload.type==='run.status'&&m.event.payload.status==='completed');
          socket.terminate();await server.close();closed=true;
          assert.equal(inspectTranscriptJournal(config).pending,0);
          console.log(JSON.stringify({sessionId,localPendingDuringOutage:local.pending,modelCalled:false}));
        }finally{socket.terminate();if(!closed)await server.close();}
        ''')
        self.assertFalse(result['modelCalled']);self.assertGreater(result['localPendingDuringOutage'],0)
        code,data,_=self.request(route='/api/transcripts/sessions/'+result['sessionId']+'?limit=100',browser=True)
        self.assertEqual(code,200,data);page=data['result']
        kinds=[row['kind'] for row in page['items']]
        for expected in ('message.user','text.delta','tool.requested','approval.requested','approval.reply','approval.resolved','tool.result','run.status','transcript.end'):
            self.assertIn(expected,kinds)
        self.assertGreater(kinds.count('text.delta'),1)
        self.assertTrue(page['runs'][0]['capture_complete'])
        self.assertEqual(len(page['runs']),1)

    def test_actual_native_run_addition_reuses_one_central_concurrency_slot(self):
        result=self.script(r"""
        const token='fixture-'+randomUUID(),server=createProxyServer({token,dataDir,host:'127.0.0.1',
          claude:{executable:'/fixture/not-executed'},tunnel:{},files:false});
        const url=await server.listen(0),socket=new WebSocket(url.replace('http','ws')+'/ws');
        const messages=[];socket.on('message',raw=>messages.push(JSON.parse(raw.toString())));
        const wait=async(predicate)=>{const deadline=Date.now()+12000;while(Date.now()<deadline){const i=messages.findIndex(predicate);if(i>=0)return messages.splice(i,1)[0];await new Promise(r=>setTimeout(r,5));}throw new Error('fixture wait timed out');};
        const request=async(command)=>{const requestId=randomUUID();socket.send(JSON.stringify({...command,requestId}));const value=await wait(m=>m.type==='response'&&m.requestId===requestId);assert.equal(value.ok,true,JSON.stringify(value));return value;};
        let closed=false;
        try{
          await new Promise((resolve,reject)=>{socket.once('open',resolve);socket.once('error',reject);});
          socket.send(JSON.stringify({type:'auth',token,protocolVersion:PROTOCOL_VERSION,deviceName:'fixture'}));socket.send(JSON.stringify({type:'device',id:randomUUID()}));
          await wait(m=>m.type==='ready');
          const {sessionId}=await request({type:'server.session.create',title:'continuation fixture'});
          await request({type:'message.send',sessionId,text:'首次输入',scenario:'chat'});
          const first=await wait(m=>m.type==='session.fragment'&&m.payload.type==='text.delta');
          await request({type:'message.send',sessionId,text:'同一个真实运行的补充',scenario:'chat'});
          const second=await wait(m=>m.type==='session.fragment'&&m.payload.type==='text.delta');
          assert.equal(first.runId,second.runId);assert.equal(nativeRuns,1);assert.equal(receivedNativeMessages.length,2);
          assert.ok(receivedNativeMessages[0].message.content.endsWith('首次输入'));assert.ok(receivedNativeMessages[1].message.content.endsWith('同一个真实运行的补充'));
          await wait(m=>m.type==='session.event'&&m.event.payload.type==='run.status'&&m.event.payload.status==='completed');
          socket.terminate();await server.close();closed=true;
          assert.equal(inspectTranscriptJournal(config).pending,0);
          console.log(JSON.stringify({sessionId,nativeRuns,inputs:receivedNativeMessages.length,providerCalled:false}));
        }finally{socket.terminate();if(!closed)await server.close();}
        """,native_fixture=True)
        self.assertEqual((result['nativeRuns'],result['inputs']),(1,2));self.assertFalse(result['providerCalled'])
        code,data,_=self.request(route='/api/transcripts/sessions/'+result['sessionId']+'?limit=100',browser=True)
        self.assertEqual(code,200,data);page=data['result'];self.assertEqual(len(page['runs']),1);self.assertTrue(page['runs'][0]['capture_complete'])
        users=[json.loads(row['payload_json']) for row in page['items'] if row['kind']=='message.user']
        self.assertEqual(len(users),2);self.assertNotEqual(users[0]['admission_event_id'],users[1]['admission_event_id'])
        self.assertEqual(users[0]['source_run_id'],users[1]['source_run_id'])
        self.assertEqual(self.store._db.execute("SELECT max_concurrency FROM customers WHERE customer_id='alice'").fetchone()[0],1)

    def test_real_native_input_yields_identical_explicit_attachment_bytes(self):
        result=self.script(r'''
        const attachment=await readAttachment(new File([Buffer.from('89504e470d0a1a0a00000000','hex')],'image.png',{type:'image/png'}));
        const emitted=[],input=new NativeInput(randomUUID(),event=>emitted.push(event));
        const messageId=randomUUID();input.submit(messageId,'用户输入',attachment);
        const iterator=input.stream(),message=(await iterator.next()).value;
        assert.equal(message.message.content[0].text,'用户输入');assert.equal(message.message.content[1].source.data,attachment.data_base64);
        assert.deepEqual(emitted.map(e=>e.status),['submitted','queued']);input.close();await iterator.return();
        console.log(JSON.stringify({bytes:attachment.bytes,modelCalled:false}));
        ''')
        self.assertEqual(result['bytes'],12);self.assertFalse(result['modelCalled'])


if __name__=='__main__':unittest.main()
