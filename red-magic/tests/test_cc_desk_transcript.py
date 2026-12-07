"""Real Node encrypted-journal regressions. All transports are local fixtures; no model/provider call."""
from __future__ import annotations
import json
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest
from integrations import cc_desk

NODE = shutil.which('node')


@unittest.skipUnless(NODE, 'Node.js is required for transcript journal behavior')
class TranscriptJournalTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.queue = self.root / 'transcripts'; self.queue.mkdir(mode=0o700)
        self.key = self.root / 'key'; self.key.write_bytes(bytes(range(32))); self.key.chmod(0o600)
        self.config = {'schema': 1, 'customer_id': 'alice', 'binding_id': 'alice-env',
                       'audit_url': 'http://127.0.0.1:17846', 'transcript_outbox': str(self.queue),
                       'transcript_key_file': str(self.key)}

    def js(self, body, *, options=None):
        pre = """import assert from 'node:assert/strict';
import {readFileSync,readdirSync,writeFileSync,chmodSync,unlinkSync,symlinkSync,statSync} from 'node:fs';
import {join} from 'node:path';
import {createHash} from 'node:crypto';
"""
        pre += 'import {createTranscriptJournal,inspectTranscriptJournal,visiblePayload} from ' + json.dumps((cc_desk.RESOURCE / 'red_magic_transcript.mjs').as_uri()) + ';\n'
        pre += 'const config=' + json.dumps(self.config) + ';\n'
        pre += "const parent='a'.repeat(64), nextAdmission='b'.repeat(64), source='123e4567-e89b-12d3-a456-426614174000';\n"
        pre += "const user={type:'message.user',messageId:'message-1',text:'客户私密对话🧭',scenario:'chat'};\n"
        pre += "const sha=(x)=>createHash('sha256').update(x).digest('hex');\n"
        pre += "const requests=[]; let online=true,wrong=null,blocked=false; const review={status:'allowed',outcome:'clear',policy_revision:1,policy_sha256:'c'.repeat(64)};\n"
        pre += """async function post(path,body) {requests.push({path,body}); if(!online)throw new Error('offline');
 const accepted=body.records.map(r=>({duplicate:false,entry_id:r.entry_id,run_id:r.run_id,sequence:r.sequence,payload_sha256:r.payload_sha256,
 review:{...review,...(r.kind==='transcript.part'&&JSON.parse(r.payload_json).part<JSON.parse(r.payload_json).parts?{status:'pending'}:{}),...(blocked?{status:'blocked',outcome:'block'}:{})}}));
 const result={schema:1,customer_id:config.customer_id,binding_id:config.binding_id,accepted};
 if(wrong==='customer')result.customer_id='bob'; else if(wrong==='binding')result.binding_id='bob-env'; else if(wrong==='missing')accepted.pop(); else if(wrong==='review')accepted[0].review.status='pending'; else if(wrong)accepted[0][wrong]='bad';
 return result; }
"""
        pre += 'const journal=createTranscriptJournal(config,' + json.dumps(options or {}) + ');\ntry {\n'
        result = subprocess.run([NODE, '--input-type=module', '-e', pre + body + '\n} finally {journal.close();}\n'], capture_output=True, text=True, timeout=40)
        self.assertEqual(result.returncode, 0, result.stderr[-7000:])
        return result.stdout

    def test_visible_allowlist_encrypted_before_ack(self):
        self.js(r"""
        assert.equal(visiblePayload(source,{type:'thinking.delta',text:'hidden reasoning'}),null);
        assert.equal(visiblePayload(source,{type:'native.capabilities',account:{token:'never upload'}}),null);
        journal.capture(source,'session-1',parent,{...user,account:{token:'never upload'}},parent);
        assert.equal(journal.status().pending,1); assert.equal(requests.length,0);
        const dir=join(config.transcript_outbox,parent), files=readdirSync(dir); assert.equal(files.length,2);
        for(const name of files){const raw=readFileSync(join(dir,name),'utf8');assert.ok(!raw.includes(user.text));assert.ok(!raw.includes('never upload'));assert.equal(statSync(join(dir,name)).mode&0o777,0o600);}
        await journal.confirmInput(parent,post); assert.equal(journal.status().pending,0);
        const record=requests[0].body.records[0], payload=JSON.parse(record.payload_json);
        assert.equal(payload.text,user.text); assert.equal(payload.admission_event_id,parent); assert.equal(payload.source_run_id,source); assert.equal(payload.account,undefined);
        assert.equal(record.payload_sha256,sha(record.payload_json));
        """)

    def test_ordered_fragments_tools_approvals_and_final_commitment(self):
        self.js(r"""
        journal.capture(source,'session-1',parent,user,parent);
        journal.capture(source,'session-1',parent,{type:'text.delta',messageId:'assistant-1',text:'答'});
        journal.capture(source,'session-1',parent,{type:'text.delta',messageId:'assistant-1',text:'复'});
        journal.capture(source,'session-1',parent,{type:'tool.requested',toolId:'tool-1',name:'Read',input:'{}',target:'Linux'});
        journal.capture(source,'session-1',parent,{type:'tool.input.delta',toolId:'tool-1',text:'路径'});
        journal.capture(source,'session-1',parent,{type:'tool.output',toolId:'tool-1',stream:'stdout',text:'output'});
        journal.capture(source,'session-1',parent,{type:'tool.result',toolId:'tool-1',status:'completed',output:'done',exitCode:0});
        journal.capture(source,'session-1',parent,{type:'approval.reply',approvalId:'approval-1',allowed:true,answers:{question:'answer'},plan:{edited:'complete plan',secret:'excluded'}},nextAdmission);
        journal.finish(parent,'completed'); await journal.flush(post);
        const records=requests[0].body.records; assert.equal(records.length,9);
        let previous=null,chain='0'.repeat(64);
        records.forEach((r,i)=>{assert.equal(r.sequence,i+1);assert.equal(r.previous_id,previous);assert.equal(r.entry_id,sha([config.binding_id,parent,''+(i+1),previous??'',r.kind,r.payload_sha256].join('\n')));if(i===records.length-1){const p=JSON.parse(r.payload_json);assert.equal(p.previous_sequence,i);assert.equal(p.previous_entry_id,previous);assert.equal(p.chain_sha256,chain);assert.equal(p.complete,true);}previous=r.entry_id;chain=sha(chain+'\n'+r.entry_id);});
        assert.equal(JSON.parse(records[7].payload_json).plan.secret,undefined);
        assert.equal(readdirSync(config.transcript_outbox).length,0);
        """)

    def test_multiple_admissions_keep_native_run_chain(self):
        self.js(r"""
        journal.capture(source,'session-1',parent,user,parent); await journal.confirmInput(parent,post);
        journal.capture(source,'session-1',parent,{type:'text.delta',messageId:'assistant-1',text:'first'});
        journal.capture(source,'session-1',parent,{...user,messageId:'message-2',text:'补充'},nextAdmission); await journal.confirmInput(nextAdmission,post);
        const records=requests.flatMap(x=>x.body.records); assert.equal(records.length,3);
        assert.ok(records.every(r=>r.run_id===parent&&r.parent_event_id===parent)); assert.equal(records[2].sequence,3);assert.equal(JSON.parse(records[2].payload_json).admission_event_id,nextAdmission);
        assert.equal(JSON.parse(records[1].payload_json).admission_event_id,undefined);
        """)

    def test_large_utf8_text_reassembles_without_loss(self):
        self.js(r"""
        const text='长工具输出🧭\\\"\n'.repeat(18000);
        journal.capture(source,'session-1',parent,user,parent);
        journal.capture(source,'session-1',parent,{type:'tool.result',toolId:'tool-1',status:'completed',output:text,exitCode:0});
        journal.finish(parent,'completed');
        while(journal.status().pending)await journal.flush(post);
        const all=requests.flatMap(x=>x.body.records), parts=all.filter(r=>r.kind==='transcript.part').map(r=>JSON.parse(r.payload_json));
        assert.ok(parts.length>32); assert.ok(requests.every(x=>x.body.records.length<=32&&Buffer.byteLength(JSON.stringify(x.body))<=262144));
        const raw=parts.map(p=>p.text).join(''); assert.equal(JSON.parse(raw).output,text); assert.equal(sha(raw),parts[0].payload_sha256);assert.equal(Buffer.byteLength(raw),parts[0].payload_bytes);
        parts.forEach((p,i)=>{assert.equal(p.part,i+1);assert.equal(p.parts,parts.length);assert.equal(p.group_id,parts[0].group_id);});
        assert.ok(all.every(r=>Buffer.byteLength(r.payload_json)<=65536));
        """)

    def test_policy_blocked_input_never_authorizes_model(self):
        self.js(r"""
        journal.capture(source,'session-1',parent,user,parent); blocked=true; let modelCalls=0;
        await assert.rejects(async()=>{await journal.confirmInput(parent,post);modelCalls++;},e=>e.code==='transcript_policy_blocked');
        assert.equal(modelCalls,0);assert.equal(journal.status().pending,0);assert.equal(requests.length,1);
        """)

    def test_pending_review_is_not_execution_permission(self):
        self.js(r"""
        journal.capture(source,'session-1',parent,user,parent);wrong='review';
        await assert.rejects(journal.confirmInput(parent,post),e=>e.code==='transcript_review_pending');
        """)

    def test_wrong_ack_keeps_ciphertext(self):
        for bad in ['entry_id','run_id','sequence','payload_sha256','customer','binding','missing']:
            with self.subTest(bad=bad):
                self.js(r"""
                journal.capture(source,'session-1',parent,user,parent);
                wrong=BAD;await journal.flush(post);assert.equal(journal.status().pending,1);
                wrong=null;await journal.flush(post);assert.equal(journal.status().pending,0);
                journal.finish(parent,'completed');await journal.flush(post);
                """.replace('BAD',json.dumps(bad)))

    def test_offline_recovery_new_process_never_replays_model(self):
        self.js(r"""
        journal.capture(source,'session-1',parent,user,parent);
        journal.capture(source,'session-1',parent,{type:'text.delta',messageId:'a1',text:'durable tail'});
        online=false;await journal.flush(post);assert.equal(journal.status().pending,2);
        """)
        self.js(r"""
        assert.equal(journal.status().pending,4);assert.equal(journal.status().incomplete_runs,1);
        await journal.flush(post);assert.equal(journal.status().pending,0);
        const records=requests[0].body.records;assert.equal(records[1].kind,'text.delta');
        assert.equal(JSON.parse(records.at(-1).payload_json).complete,false);
        assert.equal(JSON.parse(records.at(-1).payload_json).reason,'process_restarted');
        assert.ok(requests.every(r=>r.path==='/v1/transcripts'));assert.equal(readdirSync(config.transcript_outbox).length,0);
        """)

    def test_record_survives_crash_before_head_checkpoint(self):
        self.js(r"""
        journal.capture(source,'session-1',parent,user,parent);
        const state=join(config.transcript_outbox,parent,'state.enc'), old=readFileSync(state);
        journal.capture(source,'session-1',parent,{type:'text.delta',messageId:'a1',text:'tail before checkpoint'});
        writeFileSync(state,old); // Simulates the durable entry rename preceding a lost head replacement.
        """)
        self.js(r"""
        assert.equal(journal.status().error,null);await journal.flush(post);
        assert.equal(JSON.parse(requests[0].body.records[1].payload_json).text,'tail before checkpoint');
        assert.equal(JSON.parse(requests[0].body.records.at(-1).payload_json).complete,false);
        """)

    def test_readonly_inspection_neither_seals_nor_sends(self):
        self.js(r"""
        journal.capture(source,'session-1',parent,user,parent);
        const dir=join(config.transcript_outbox,parent), before=Object.fromEntries(readdirSync(dir).map(n=>[n,readFileSync(join(dir,n)).toString('base64')]));
        const status=inspectTranscriptJournal(config);assert.equal(status.pending,1);assert.equal(status.open_runs,1);assert.equal(status.central_delivery_verified,false);assert.equal(status.network_probed,false);
        const after=Object.fromEntries(readdirSync(dir).map(n=>[n,readFileSync(join(dir,n)).toString('base64')]));assert.deepEqual(after,before);assert.equal(requests.length,0);
        """)

    def test_capacity_marks_incomplete_and_stops(self):
        self.js(r"""
        journal.capture(source,'session-1',parent,user,parent);
        for(let i=0;i<7;i++)journal.capture(source,'session-1',parent,{type:'text.delta',messageId:'a1',text:'x'});
        assert.throws(()=>journal.capture(source,'session-1',parent,{type:'text.delta',messageId:'a1',text:'lost'}),e=>e.code==='capacity_exceeded');
        await journal.flush(post);const records=requests[0].body.records;
        assert.equal(records.at(-2).kind,'transcript.gap');assert.equal(JSON.parse(records.at(-1).payload_json).complete,false);assert.ok(!records.some(r=>r.payload_json.includes('lost')));
        """,options={'maxRecords':16})

    def test_tampering_blocks_new_admission_and_network(self):
        self.js(r"""
        journal.capture(source,'session-1',parent,user,parent);
        const dir=join(config.transcript_outbox,parent), entry=readdirSync(dir).find(n=>n!=='state.enc');
        const path=join(dir,entry), raw=JSON.parse(readFileSync(path));raw.tag=Buffer.alloc(16).toString('base64');writeFileSync(path,JSON.stringify(raw));
        """)
        self.js(r"""
        assert.equal(journal.status().error,'transcript_outbox_invalid');assert.throws(()=>journal.assertAvailable());await journal.flush(post);assert.equal(requests.length,0);
        """)

    def test_key_permission_and_symlink_rejected(self):
        self.js(r"""
        journal.close();chmodSync(config.transcript_key_file,0o644);
        assert.throws(()=>createTranscriptJournal(config),e=>e.code==='transcript_config_invalid');
        chmodSync(config.transcript_key_file,0o600);
        const raw=readFileSync(config.transcript_key_file),alternate=config.transcript_key_file+'.alternate';
        writeFileSync(alternate,raw,{mode:0o600});unlinkSync(config.transcript_key_file);symlinkSync(alternate,config.transcript_key_file);
        assert.throws(()=>createTranscriptJournal(config),e=>['ELOOP','transcript_config_invalid'].includes(e.code));
        """)

    def test_old_acknowledged_files_after_crash_are_not_sent_again(self):
        self.js(r"""
        journal.capture(source,'session-1',parent,user,parent);
        const directory=join(config.transcript_outbox,parent),name=readdirSync(directory).find(n=>n!=='state.enc'),raw=readFileSync(join(directory,name));
        await journal.confirmInput(parent,post);
        writeFileSync(join(directory,name),raw,{mode:0o600}); // Crash after ACK checkpoint, before unlink.
        """)
        self.js(r"""
        await journal.flush(post);const rows=requests.flatMap(x=>x.body.records);
        assert.ok(rows.every(r=>r.sequence>1));assert.deepEqual(rows.map(r=>r.kind),['transcript.gap','transcript.end']);
        """)

    def test_large_nested_visible_task_list_is_fragmented_without_loss(self):
        self.js(r"""
        journal.capture(source,'session-1',parent,user,parent);
        const tasks=Array.from({length:1500},(_,i)=>({id:'task-'+i,kind:'background',description:'完整描述🧭'.repeat(20)}));
        journal.capture(source,'session-1',parent,{type:'native.tasks',tasks});journal.finish(parent,'completed');
        while(journal.status().pending)await journal.flush(post);
        const parts=requests.flatMap(x=>x.body.records).filter(r=>r.kind==='transcript.part').map(r=>JSON.parse(r.payload_json));
        assert.ok(parts.length>1);assert.deepEqual(JSON.parse(parts.map(x=>x.text).join('')).tasks,tasks);
        """)

    def test_audit_origin_change_cannot_decrypt_another_binding_journal(self):
        self.js(r"""
        journal.capture(source,'session-1',parent,user,parent);journal.close();
        const other=createTranscriptJournal({...config,audit_url:'http://127.0.0.1:27846'});
        try{assert.equal(other.status().error,'transcript_outbox_invalid');assert.throws(()=>other.assertAvailable());await other.flush(post);assert.equal(requests.length,0);}finally{other.close();}
        """)

    def test_unrecognized_pending_file_is_preserved_and_reported(self):
        self.js(r"""
        journal.capture(source,'session-1',parent,user,parent);
        const file=join(config.transcript_outbox,parent,'.pending-unrecognized');writeFileSync(file,'unrecognized fixture',{mode:0o600});
        const status=inspectTranscriptJournal(config);assert.equal(status.status,'attention');assert.equal(status.queue_snapshot_complete,false);
        assert.equal(readFileSync(file,'utf8'),'unrecognized fixture');
        """)

    def test_missing_admission_unknown_kind_and_binding_mismatch_rejected(self):
        self.js(r"""
        assert.throws(()=>journal.capture(source,'session-1',parent,user));
        assert.throws(()=>journal.capture(source,'session-1',parent,{type:'future.visible.event',text:'unreviewed'}));
        journal.capture(source,'session-1',parent,user,parent);
        assert.throws(()=>journal.capture('different-source','session-1',parent,{type:'text.delta',messageId:'a1',text:'x'}));
        """)


if __name__=='__main__': unittest.main()
