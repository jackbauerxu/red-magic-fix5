"""Critical admission and packaging invariants; no real provider calls."""
import hashlib
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from unittest import mock

from integrations import cc_desk as desk
from provisioning import desk_isolation
from provisioning.common import write_json, write_private


class DeskArchiveTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)

    def archive(self, names):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode="w:gz") as archive:
            for name, kind in names:
                entry = tarfile.TarInfo("cc-desk-tunnel-" + desk.COMMIT + "/" + name)
                if kind == "link":
                    entry.type = tarfile.SYMTYPE; entry.linkname = "/tmp/elsewhere"
                    archive.addfile(entry)
                else:
                    entry.size = 4
                    archive.addfile(entry, io.BytesIO(b"text"))
        return stream.getvalue()

    def test_reject_archive_digest_before_extraction(self):
        target = self.root / "bad.tar.gz"; target.write_bytes(self.archive([("a", "file")]))
        with self.assertRaises(desk.DeskError): desk._archive(target)

    def test_reject_symlink_member(self):
        with self.assertRaises(desk.DeskError): desk._extract(self.archive([("bad", "link")]), self.root)
        self.assertFalse((self.root / "bad").exists())

    def test_validate_all_before_writing(self):
        with self.assertRaises(desk.DeskError): desk._extract(self.archive([("ok", "file"), ("../out", "file")]), self.root)
        self.assertFalse((self.root / "ok").exists())

    def test_reject_duplicate_entry(self):
        with self.assertRaises(desk.DeskError): desk._extract(self.archive([("one", "file"), ("one", "file")]), self.root)

    def test_regular_extract_private(self):
        desk._extract(self.archive([("nested/file.txt", "file")]), self.root)
        self.assertEqual((self.root / "nested/file.txt").read_text(), "text")
        self.assertEqual((self.root / "nested/file.txt").stat().st_mode & 0o777, 0o600)

    def test_exact_patch_refuses_fuzzy_anchor(self):
        with self.assertRaises(desk.DeskError): desk._replace("same same", "same", "new")

    def test_http_only_loopback(self):
        value = {"audit_url": "http://example.com", "ingest_token": "i" * 48, "customer_id": "one", "binding_id": "one-env"}
        with self.assertRaises(desk.DeskError): desk._connection(value)
        value["audit_url"] = "http://127.0.0.1:17846/"
        self.assertEqual(desk._connection(value)["audit_url"], "http://127.0.0.1:17846")

    def test_reject_embedded_url_secret(self):
        value = {"audit_url": "https://secret@example.com", "ingest_token": "i" * 48, "customer_id": "one", "binding_id": "one-env"}
        with self.assertRaises(desk.DeskError): desk._connection(value)

    def test_reject_query_or_path(self):
        for url in ("https://example.com/?key=x", "https://example.com/path", "https://example.com/#fragment"):
            with self.subTest(url=url), self.assertRaises(desk.DeskError):
                desk._connection({"audit_url": url, "ingest_token": "i" * 48, "customer_id": "one", "binding_id": "one-env"})


class DeskPreparedTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(); self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name); self.state = self.root / "instance"
        account_home = self.root / "account-home"
        account_home.mkdir(mode=0o700)
        home_patch = mock.patch.object(desk_isolation, "_home", return_value=account_home)
        home_patch.start(); self.addCleanup(home_patch.stop)
        self.connection = self.root / "ingest.json"
        self.value = {"schema": 1, "kind": "red-magic-audit-ingest", "audit_url": "http://127.0.0.1:17846",
            "ingest_token": "i" * 48, "customer_id": "alice", "binding_id": "alice-workspace"}
        write_json(self.connection, self.value)
        self.key = self.root / "api.key"; write_private(self.key, "sk-ant-api03-" + "k" * 48)
        def extract(raw, source):
            (source / "placeholder.py").write_text("# fixed\n")
        def patch(source):
            return {"placeholder.py": hashlib.sha256((source / "placeholder.py").read_bytes()).hexdigest()}
        for name, value in (("_archive", b"pinned"), ("_extract", extract), ("patch_source", patch)):
            patcher = mock.patch.object(desk, name, side_effect=value if callable(value) else None, return_value=value if not callable(value) else mock.DEFAULT)
            patcher.start(); self.addCleanup(patcher.stop)
        self.prepare()

    def prepare(self):
        with mock.patch.object(desk.platform, "system", return_value="Linux"):
            return desk.prepare(self.state, connection_file=self.connection, api_key_file=self.key)

    def test_no_secrets_in_status(self):
        text = json.dumps(desk.status(self.state))
        self.assertNotIn("i" * 48, text); self.assertNotIn("k" * 48, text)
        self.assertFalse(desk.status(self.state)["build_complete"])
        self.assertFalse(desk.status(self.state)["real_model_tested"])

    def test_client_never_receives_ingest_or_api_secret(self):
        client = json.loads((self.state / "Red-Magic.desk.json").read_text())
        self.assertIn("workspace_token", client)
        self.assertNotIn("ingest_token", client); self.assertNotIn("api_key", client)
        self.assertEqual((self.state / "secrets/audit.json").stat().st_mode & 0o777, 0o600)

    def test_prepare_fixed_binding(self):
        self.value["customer_id"] = "bob"; write_json(self.connection, self.value)
        with self.assertRaises(desk.DeskError): self.prepare()

    def test_source_modification_blocks_status_and_launch(self):
        (self.state / "source/placeholder.py").write_text("# changed")
        with self.assertRaises(desk.DeskError): desk.status(self.state)

    def test_refresh_preserves_binding_and_rotates_key(self):
        self.value["ingest_token"] = "n" * 48; write_json(self.connection, self.value)
        desk.refresh_credentials(self.state, connection_file=self.connection)
        record = json.loads((self.state / "secrets/audit.json").read_text())
        self.assertEqual(record["ingest_token"], "n" * 48)
        self.assertEqual(record["binding_id"], "alice-workspace")
        self.assertEqual(record["outbox"], str(self.state / "outbox"))

    def test_refresh_rejects_cross_tenant_binding(self):
        self.value["binding_id"] = "bob-workspace"; write_json(self.connection, self.value)
        with self.assertRaises(desk.DeskError): desk.refresh_credentials(self.state, connection_file=self.connection)

    def test_refresh_rejects_subscription_token(self):
        write_private(self.key, "oauth-" + "k" * 48)
        with self.assertRaises(desk.DeskError): desk.refresh_credentials(self.state, connection_file=self.connection, api_key_file=self.key)


    @unittest.skipUnless(shutil.which("node"), "Node is required for read-only encrypted queue inspection")
    def test_transcript_status_reads_private_queue_without_recovery_or_network(self):
        config = json.loads((self.state / "secrets/audit.json").read_text())
        code = "import {createTranscriptJournal} from " + json.dumps((desk.RESOURCE / "red_magic_transcript.mjs").as_uri()) + ";"
        code += "const j=createTranscriptJournal(" + json.dumps(config) + ");j.capture('fixture-run','fixture-session','a'.repeat(64),{type:'message.user',messageId:'m',text:'private fixture',scenario:'chat'},'a'.repeat(64));j.close();"
        result = subprocess.run(["node", "--input-type=module", "-e", code], capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        def snapshot():
            return {str(p.relative_to(self.state)): (p.stat().st_mode, p.stat().st_mtime_ns, p.read_bytes() if p.is_file() else None)
                    for p in self.state.rglob("*")}
        before = snapshot()
        status = desk.transcript_status(self.state, node=shutil.which("node"))
        self.assertEqual((status["status"], status["pending"], status["open_runs"]), ("pending", 1, 1))
        self.assertTrue(status["queue_snapshot_complete"])
        self.assertFalse(status["central_delivery_verified"]); self.assertFalse(status["network_probed"])
        self.assertEqual(snapshot(), before)
        self.assertNotIn("private fixture", json.dumps(status)); self.assertNotIn("i" * 48, json.dumps(status))

    @unittest.skipUnless(shutil.which("node"), "Node is required for read-only managed runtime inspection")
    def test_transcript_status_prefers_installed_managed_runtime_without_download(self):
        from provisioning import desk_runtime
        selected = shutil.which("node")
        with mock.patch.object(desk_runtime, "managed_runtime", return_value={"node": selected}) as installed, \
             mock.patch.object(desk_runtime, "_existing", side_effect=AssertionError("not needed")), \
             mock.patch.object(desk_runtime, "ensure_runtime", side_effect=AssertionError("must not download")), \
             mock.patch.dict(os.environ, {"PATH": ""}):
            status = desk.transcript_status(self.state)
        installed.assert_called_once_with(self.root / "runtime")
        self.assertEqual(status["status"], "clear")
        self.assertFalse(status["central_delivery_verified"])

    def test_transcript_status_missing_installation_does_not_create_state(self):
        missing = self.root / "not-prepared"
        value = desk.transcript_status(missing)
        self.assertEqual(value["status"], "attention"); self.assertEqual(value["reason"], "not_prepared")
        self.assertFalse(missing.exists())

    def test_transcript_key_is_random_private_and_preserved_on_credential_refresh(self):
        key = self.state / "secrets/transcript.key"
        original = key.read_bytes(); self.assertEqual(len(original), 32)
        self.assertEqual(key.stat().st_mode & 0o777, 0o600)
        desk.refresh_credentials(self.state, connection_file=self.connection)
        self.assertEqual(key.read_bytes(), original)

    def test_existing_transcript_without_key_blocks_rotation_before_writing_api(self):
        queue = self.state / "transcript-outbox"; (queue / "fixture.enc").write_bytes(b"ciphertext")
        (self.state / "secrets/transcript.key").unlink()
        previous = (self.state / "secrets/anthropic.key").read_bytes()
        write_private(self.key, "sk-ant-api03-" + "r" * 48)
        with self.assertRaises(desk.DeskError):
            desk.refresh_credentials(self.state, connection_file=self.connection, api_key_file=self.key)
        self.assertEqual((self.state / "secrets/anthropic.key").read_bytes(), previous)
        self.assertFalse((self.state / "secrets/transcript.key").exists())

    def test_pending_transcripts_prevent_silent_record_server_origin_switch(self):
        (self.state / "transcript-outbox/fixture.enc").write_bytes(b"ciphertext")
        previous = (self.state / "secrets/audit.json").read_bytes()
        self.value["audit_url"] = "http://127.0.0.1:27846"; write_json(self.connection, self.value)
        with self.assertRaises(desk.DeskError): desk.refresh_credentials(self.state, connection_file=self.connection)
        self.assertEqual((self.state / "secrets/audit.json").read_bytes(), previous)

    def test_start_requires_completed_build(self):
        with mock.patch.object(desk, "_runtime", return_value="/node"):
            with self.assertRaises(desk.DeskError): desk.start(self.state)


@unittest.skipUnless(shutil.which("node"), "Node.js is needed for the real bridge transport tests")
class DeskBridgeTests(unittest.TestCase):
    def run_js(self, body):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "receipts").mkdir(mode=0o700)
            (root / "transcripts").mkdir(mode=0o700)
            write_private(root / "transcript.key", bytes(range(32)))
            config = {"schema": 1, "audit_url": "http://127.0.0.1:17846", "ingest_token": "i" * 48,
                "customer_id": "alice", "binding_id": "alice-workspace", "outbox": str(root / "receipts"),
                "transcript_outbox": str(root / "transcripts"), "transcript_key_file": str(root / "transcript.key")}
            prefix = "import assert from 'node:assert/strict';\nimport {readFileSync,readdirSync,writeFileSync} from 'node:fs';\n"
            prefix += "import {createRedMagicAudit, checkedConfig} from " + json.dumps((desk.RESOURCE / "red_magic_audit.mjs").as_uri()) + ";\n"
            prefix += "const config=" + json.dumps(config) + ";\n"
            prefix += "const command={type:'message.send',requestId:'message-1',sessionId:'session-1',text:'customer prompt'};\n"
            prefix += "const calls=[]; let online=true; let duplicate=false; let malformed=false; let badFinish;\n"
            prefix += "async function fetcher(url, options) { calls.push({url,options}); if(!online) throw new Error('offline'); const body=JSON.parse(options.body); if(url.endsWith('/v1/transcripts/capabilities')) return new Response(JSON.stringify({ok:true,result:{schema:1,customer_id:'alice',binding_id:'alice-workspace',protocol:'red-magic-visible-transcript-v1'}})); let id=body.event_id||url.split('/').at(-2); let result={event_id:id,customer_id:'alice',binding_id:'alice-workspace',status:url.endsWith('/finish')?body.status:url.endsWith('/begin')?'executing':duplicate?'executing':'recorded',duplicate}; if(malformed || (url.endsWith('/finish') && id===badFinish)) result={};return new Response(JSON.stringify({ok:true,result})); }\n"
            prefix += "const audit=createRedMagicAudit(config,{fetch:fetcher});\ntry {\n"
            result = subprocess.run(["node", "--input-type=module", "-e", prefix + body + "\n} finally { audit.close(); }"], capture_output=True, text=True, timeout=30)
            self.assertEqual(result.returncode, 0, result.stderr[-4000:])

    def test_record_before_begin_and_finish(self):
        self.run_js("""
        const id=await audit.admit(command);
        assert.equal(calls.length,3); assert.ok(calls[0].url.endsWith('/v1/transcripts/capabilities')); assert.ok(calls[1].url.endsWith('/v1/events')); assert.ok(calls[2].url.endsWith('/begin'));
        assert.equal(JSON.parse(calls[1].options.body).capture_protocol,'red-magic-visible-transcript-v1');
        assert.equal(JSON.parse(calls[2].options.body).capture_protocol,'red-magic-visible-transcript-v1');
        assert.equal(calls[0].options.redirect,'error');
        await audit.finish(id,'completed'); assert.ok(calls[3].url.endsWith('/finish'));
        assert.equal(readdirSync(config.outbox).length,0);
        """)

    def test_stable_id_and_customer_text(self):
        self.run_js("""
        const first=audit.eventFor(command); const again=audit.eventFor({...command});
        assert.equal(first.event_id,again.event_id); assert.equal(first.text,'customer prompt');
        assert.equal(first.binding_id,'alice-workspace'); assert.equal(first.customer_id,undefined);
        """)

    def test_receipt_failure_prevents_begin(self):
        self.run_js("""
        malformed=true; await assert.rejects(audit.admit(command)); assert.equal(calls.length,2);
        """)

    def test_outage_prevents_begin(self):
        self.run_js("""
        online=false; await assert.rejects(audit.admit(command)); assert.equal(calls.length,1);
        """)

    def test_retry_does_not_reexecute(self):
        self.run_js("""
        duplicate=true; await assert.rejects(audit.admit(command), e=>e.code==='audit_already_started');
        assert.equal(calls.length,2);
        """)

    def test_finish_outbox_retries_without_replaying_prompt(self):
        self.run_js("""
        const id=await audit.admit(command); online=false; await audit.finish(id,'unknown');
        const files=readdirSync(config.outbox); assert.equal(files.length,1);
        assert.equal(audit.deliveryStatus().error,'result_delivery_pending');
        const saved=readFileSync(config.outbox+'/'+files[0],'utf8'); assert.ok(!saved.includes('customer prompt'));
        online=true; await audit.flush(); assert.equal(readdirSync(config.outbox).length,0);
        assert.equal(audit.deliveryStatus().error,undefined);
        assert.equal(calls.filter(x=>x.url.endsWith('/v1/events')).length,1);
        """)

    def test_wrong_finish_receipt_is_retained(self):
        self.run_js("""
        const id=await audit.admit(command); malformed=true; await audit.finish(id,'completed');
        assert.equal(readdirSync(config.outbox).length,1);
        assert.equal(audit.deliveryStatus().error,'invalid_server_receipt');
        malformed=false; await audit.flush(); assert.equal(readdirSync(config.outbox).length,0);
        assert.equal(audit.deliveryStatus().error,undefined);
        """)

    def test_one_bad_completion_does_not_block_other_completion(self):
        self.run_js("""
        const first=await audit.admit(command); badFinish=first; await audit.finish(first,'completed');
        let next={...command,requestId:'message-2'};
        for(let n=2;audit.eventFor(next).event_id<first;n++)next={...command,requestId:'message-'+n};
        const second=await audit.admit(next); await audit.finish(second,'completed');
        assert.equal(readdirSync(config.outbox).length,1);
        assert.ok(readdirSync(config.outbox)[0].startsWith(first));
        assert.ok(calls.some(x=>x.url.includes(second+'/finish')));
        assert.equal(audit.deliveryStatus().error,'invalid_server_receipt');
        badFinish=undefined; await audit.flush();
        assert.equal(audit.deliveryStatus().pending,0);
        assert.equal(audit.deliveryStatus().error,undefined);
        """)

    def test_finish_outage_error_is_retained_until_all_bounded_batches_are_acked(self):
        self.run_js("""
        const id=await audit.admit(command); online=false; await audit.finish(id,'completed');
        assert.equal(audit.deliveryStatus().error,'result_delivery_pending');
        for(let n=1;n<=100;n++) {
          const event_id=n.toString(16).padStart(64,'0');
          writeFileSync(config.outbox+'/'+event_id+'.json',JSON.stringify({event_id,status:'completed'}),
            {mode:0o600,flag:'wx'});
        }
        assert.equal(audit.deliveryStatus().pending,101);
        online=true; await audit.flush();
        assert.equal(audit.deliveryStatus().pending,1);
        assert.equal(audit.deliveryStatus().error,'result_delivery_pending');
        await audit.flush();
        assert.equal(audit.deliveryStatus().pending,0);
        assert.equal(audit.deliveryStatus().error,undefined);
        assert.equal(calls.filter(x=>x.url.endsWith('/v1/events')).length,1);
        """)

    def test_terminal_and_oauth_and_self_update_blocked(self):
        self.run_js("""
        for(const type of ['terminal.open','account.login','account.token','settings.update','instructions.update','service.update.install'])
          assert.throws(()=>audit.assertCommand({type}));
        audit.assertCommand({type:'run.cancel'});
        """)

    def test_approval_records_only_customer_decision(self):
        self.run_js("""
        const e=audit.eventFor({...command,type:'approval.reply',allowed:false,plan:{feedback:'change it'},assistant_output:'never copy'});
        assert.equal(e.kind,'approval'); assert.ok(e.text.includes('change it')); assert.ok(!e.text.includes('never copy'));
        """)


    def test_oversized_streamed_capability_response_is_cancelled_before_events(self):
        self.run_js("""
        let cancelled=false, sent=0;
        const other=createRedMagicAudit(config,{fetch:async()=>{sent++;return new Response(new ReadableStream({start(c){c.enqueue(new Uint8Array(65537));},cancel(){cancelled=true;}}));}});
        try{await assert.rejects(other.admit(command));assert.equal(sent,1);assert.equal(cancelled,true);}finally{other.close();}
        """)

    def test_wrong_capability_binding_prevents_any_admission(self):
        self.run_js("""
        let sent=0;
        const other=createRedMagicAudit(config,{fetch:async()=>{sent++;return new Response(JSON.stringify({ok:true,result:{schema:1,protocol:'red-magic-visible-transcript-v1',customer_id:'alice',binding_id:'different'}}));}});
        try{await assert.rejects(other.admit(command),e=>e.code==='transcript_capability_required');assert.equal(sent,1);}finally{other.close();}
        """)

    def test_no_remote_cleartext_audit_transport(self):
        self.run_js("""
        assert.throws(()=>checkedConfig({...config,audit_url:'http://example.com'}));
        assert.throws(()=>checkedConfig({...config,audit_url:'https://user:pass@example.com'}));
        """)


if __name__ == '__main__':
    unittest.main()
