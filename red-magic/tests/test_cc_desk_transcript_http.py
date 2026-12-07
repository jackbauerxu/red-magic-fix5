"""Real Node fetch -> authenticated loopback AuditHTTPServer -> encrypted central ledger.

No provider is contacted; these synthetic inputs exercise the production bridge,
wire envelopes, identity/hash ACKs and pre-execution review gate together.
"""
import base64
import json
import hashlib
from pathlib import Path
import shutil
import subprocess
import unittest
from integrations import cc_desk
from provisioning.common import write_private,write_json,private_dir
from tests.test_audit_service import AuditFixture


@unittest.skipUnless(shutil.which('node'), 'Node is required for actual bridge HTTP integration')
class DeskTranscriptHTTPTests(AuditFixture):
    def run_node(self,body):
        self.login();self.agree()
        root=private_dir(Path(self.temp.name)/'workspace')
        receipt=private_dir(root/'outbox');queue=private_dir(root/'transcript-outbox')
        key=root/'transcript.key';write_private(key,bytes(range(32)))
        config={'schema':1,'audit_url':self.server.origin,'customer_id':'alice','binding_id':'desk-alice',
                'ingest_token':self.alice['ingest_token'],'outbox':str(receipt),
                'transcript_outbox':str(queue),'transcript_key_file':str(key)}
        script="import assert from 'node:assert/strict';\nimport {readAttachment} from "+json.dumps((cc_desk.RESOURCE/'red_magic_attachment.mjs').as_uri())+";\n"
        script+='import {createRedMagicAudit} from '+json.dumps((cc_desk.RESOURCE/'red_magic_audit.mjs').as_uri())+';\n'
        script+='const config='+json.dumps(config)+';const audit=createRedMagicAudit(config);\n'
        script+="const command={type:'message.send',requestId:'request-1',sessionId:'session-1',text:'请分析附件和工具输出',scenario:'chat'};\n"
        script+="const source='123e4567-e89b-12d3-a456-426614174000';\ntry {\n"+body+'\n}finally{audit.close();}'
        result=subprocess.run(['node','--input-type=module','-e',script],capture_output=True,text=True,timeout=40)
        self.assertEqual(result.returncode,0,result.stderr[-4000:])
        return json.loads(result.stdout)

    def entries(self):
        self.login(self.admin_token)  # fix5: records are admin-only; stay admin for the reads that follow
        code,data,_=self.request(route='/api/transcripts/sessions/session-1?limit=100&customer_id=alice',browser=True)
        self.assertEqual(code,200,data)
        return data['result']

    def test_full_visible_http_roundtrip_large_text_and_attachment(self):
        result=self.run_node(r'''
        const attachment=await readAttachment(new File(['附件原文🧭'.repeat(5000)],'notes.txt',{type:'text/plain'}));
        const event=await audit.admit({...command,attachment});
        audit.capture(source,command.sessionId,event,{type:'message.user',messageId:command.requestId,text:command.text,scenario:'chat',attachment},event);
        let inferenceAllowed=false;await audit.confirmInput(event);inferenceAllowed=true;
        audit.capture(source,command.sessionId,event,{type:'text.delta',messageId:'assistant-1',text:'第一片'});
        audit.capture(source,command.sessionId,event,{type:'text.delta',messageId:'assistant-1',text:'第二片🧭'});
        const output='完整工具输出\n'.repeat(14000);
        audit.capture(source,command.sessionId,event,{type:'tool.result',toolId:'tool-1',status:'completed',output,exitCode:0});
        audit.finishTranscript(event,'completed');await audit.finish(event,'completed');
        for(let i=0;audit.transcriptStatus().pending&&i<20;i++)await audit.flush();
        assert.equal(audit.transcriptStatus().pending,0);assert.equal(audit.transcriptStatus().error,null);
        console.log(JSON.stringify({event,inferenceAllowed,attachmentSha:attachment.sha256,output}));
        ''')
        self.assertTrue(result['inferenceAllowed'])
        page=self.entries();self.assertTrue(page['runs'][0]['capture_complete'])
        self.assertEqual(page['runs'][0]['status'],'complete')
        self.assertEqual([row['kind'] for row in page['items']].count('text.delta'),2)
        first=page['items'][0];self.assertEqual(first['kind'],'transcript.part')
        code,data,_=self.request(route='/api/transcripts/entries/'+first['entry_id']+'?customer_id=alice&include_content=1',browser=True)
        self.assertEqual(code,200,data)
        assembled=data['result']['assembled']
        payload=json.loads(assembled['payload_json'])
        attachment=payload['attachment'];raw=base64.b64decode(attachment['data_base64'])
        self.assertEqual(hashlib.sha256(raw).hexdigest(),result['attachmentSha'])
        self.assertEqual(raw.decode(),'附件原文🧭'*5000)
        tool=next(row for row in page['items'] if row['kind']=='transcript.part' and json.loads(row['payload_json'])['source_kind']=='tool.result')
        code,data,_=self.request(route='/api/transcripts/entries/'+tool['entry_id']+'?customer_id=alice&include_content=1',browser=True)
        self.assertEqual(code,200,data)
        self.assertEqual(json.loads(data['result']['assembled']['payload_json'])['output'],result['output'])
        for path in (Path(self.temp.name)/'audit').rglob('*'):
            if path.is_file() and path.suffix in {'.sqlite','.db'}:
                self.assertNotIn('附件原文'.encode(),path.read_bytes())

    def test_attachment_review_block_is_acknowledged_but_never_authorizes_execution(self):
        self.store.configure_review_policy(self.admin,{'schema':1,'enabled':True,'credential_action':'alert','rules':[
            {'id':'no_launch','name':'测试限制','pattern':'DO NOT EXECUTE','action':'block','case_sensitive':True,'roles':['user']}]})
        result=self.run_node(r'''
        const attachment=await readAttachment(new File(['DO NOT EXECUTE\n'.repeat(5000)],'blocked.txt',{type:'text/plain'}));
        const event=await audit.admit({...command,attachment});
        audit.capture(source,command.sessionId,event,{type:'message.user',messageId:command.requestId,text:command.text,scenario:'chat',attachment},event);
        let modelCalls=0;
        await assert.rejects(async()=>{await audit.confirmInput(event);modelCalls++;},error=>error.code==='transcript_policy_blocked');
        audit.finishTranscript(event,'failed');await audit.finish(event,'failed');
        assert.equal(audit.transcriptStatus().pending,0);
        console.log(JSON.stringify({modelCalls,event}));
        ''')
        self.assertEqual(result['modelCalls'],0)
        page=self.entries();self.assertEqual(page['runs'][0]['status'],'complete')
        self.assertTrue(any(row['review']['outcome']=='block' for row in page['items']))


if __name__=='__main__':unittest.main()
