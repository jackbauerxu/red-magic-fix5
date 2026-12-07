"""Actual loopback HTTP security and serialized facade delegation, no services."""
from __future__ import annotations

import contextlib
from concurrent.futures import ThreadPoolExecutor
import http.client
import io
import json
import os
from pathlib import Path
import tempfile
import threading
import time
import unittest
from unittest import mock

from provisioning import easy_add_user, easy_admin, easy_state, web_admin as web
from provisioning.common import Journal, lock as installation_lock, write_json, write_private


KEY = "cg_" + "A" * 48
UPSTREAM = "sk-ant-api-" + "B" * 40
RAW = "UNTRUSTED_REMOTE_ERROR"


class Fixture(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.record = {"role": "server", "runtime_prepared": True, "identity": str(self.root),
                       "toolkit_directory": str(self.root / "original-toolkit"),
                       "name": "alice", "plan": {"mode": "tunnel"}, "target": {"gateway_root": str(self.root)}}
        self.guarded_record = {**self.record, "_expected_toolkit_directory": self.record["toolkit_directory"]}
        self.user = {"name": "alice", "key_id": "stable-alice", "status": "active", "account": "provider/account",
                     "models": ["provider/*"], "limits": dict(easy_add_user.DEFAULT_LIMITS)}
        self.preview = {"signature": "private-signature", "snapshot": "private-snapshot", "user": {"name": "alice"},
                        "action": "disable", "before": self.user, "after": {**self.user, "status": "disabled"}}
        self.old_umask = os.umask(0o077)
        os.umask(self.old_umask)
        self.addCleanup(os.umask, self.old_umask)
        self.addCleanup(mock.patch.stopall)
        self.original_fresh = easy_state._fresh
        self.fresh = mock.patch.object(easy_state, "_fresh", return_value=self.record).start()
        self.summary = mock.patch.object(easy_state, "summary", return_value={
            "name": "alice", "installation_status": "complete", "runtime_status": "unchecked", "updates": {}}).start()
        self.users = mock.patch.object(easy_admin, "list_users", return_value=[self.user]).start()
        self.server = web.create_server(self.record, port=0)
        self.code = self.server.bootstrap_code
        self.thread = threading.Thread(target=lambda: self.server.serve_forever(poll_interval=.02), daemon=True)
        self.thread.start()
        self.addCleanup(self.close_server)
        self.cookie = None
        self.csrf = None

    def close_server(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=3)

    def request(self, method="GET", route="/", data=None, *, headers=None, authenticated=True, origin=True):
        selected = {}
        if data is not None:
            selected["Content-Type"] = "application/json"
        if method == "POST" and origin:
            selected["Origin"] = self.server.origin
        if authenticated and self.cookie:
            selected["Cookie"] = self.cookie
            selected["X-CGK-CSRF"] = self.csrf
        selected.update(headers or {})
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        try:
            connection.request(method, route, body=json.dumps(data).encode() if data is not None else None, headers=selected)
            response = connection.getresponse()
            body = response.read()
            info = dict(response.getheaders())
            try:
                result = json.loads(body)
            except (ValueError, UnicodeDecodeError):
                result = body
            return response.status, result, info
        finally:
            connection.close()

    def login(self):
        status, data, headers = self.request("POST", "/api/login", {"code": self.code}, authenticated=False)
        self.assertEqual(status, 200, data)
        self.cookie = headers["Set-Cookie"].split(";", 1)[0]
        self.csrf = data["csrf"]
        return data, headers

    def job(self, operation, arguments=None):
        body = {"operation": operation, "arguments": arguments or {}}
        if operation in web.MUTATING_OPERATIONS:
            body["intent_id"] = self.prepare(operation)
        status, start, _ = self.request("POST", "/api/jobs", body)
        self.assertEqual(status, 202, start)
        return self.wait_job(start["job_id"])

    def prepare(self, operation="user_apply"):
        status, result, _ = self.request("POST", "/api/job-intents", {"operation": operation})
        self.assertEqual(status, 201, result)
        return result["job_id"]

    def wait_job(self, job_id):
        deadline = time.monotonic() + 4
        while time.monotonic() < deadline:
            status, result, _ = self.request("GET", "/api/jobs/" + job_id)
            self.assertEqual(status, 200, result)
            if result["state"] in {"complete", "failed"}:
                return result
            time.sleep(.01)
        self.fail("local test job did not finish")


class HTTPSecurityTests(Fixture):
    def test_loopback_only_and_fresh_ready_server_required(self):
        self.assertEqual(self.server.server_address[0], "127.0.0.1")
        for fields in ({"role": "native-client"}, {"runtime_prepared": False}):
            with self.subTest(fields=fields), mock.patch.object(easy_state, "_fresh", return_value={**self.record, **fields}), self.assertRaises(web.WebAdminError):
                web.create_server(self.record, port=0)
        self.assertGreaterEqual(self.fresh.call_count, 1)

    def test_page_has_nonce_csp_no_cache_and_no_bootstrap_or_remote_assets(self):
        status, page, headers = self.request()
        self.assertEqual(status, 200)
        text = page.decode()
        self.assertNotIn(self.code, text)
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertIn("script-src 'nonce-", headers["Content-Security-Policy"])
        self.assertNotIn("unsafe-inline", headers["Content-Security-Policy"])
        self.assertIn("no-store", headers["Cache-Control"])
        self.assertEqual(headers["Referrer-Policy"], "no-referrer")
        self.assertEqual(headers["X-Content-Type-Options"], "nosniff")
        self.assertNotIn('src="https://', text)
        self.assertNotIn('href="https://', text)
        self.assertNotIn("localStorage", text)
        self.assertNotIn("innerHTML", text)

    def test_unauthed_requests_cannot_read_jobs_or_export_credentials(self):
        with mock.patch.object(easy_admin, "export_connection") as export:
            for method, route, body in [("GET", "/api/session", None), ("GET", "/api/jobs", None),
                                        ("GET", "/api/jobs/" + "a" * 24, None),
                                        ("POST", "/api/job-intents", {"operation": "user_apply"}),
                                        ("POST", "/api/job-intents/" + "a" * 24 + "/cancel", {}),
                                        ("POST", "/api/jobs", {"operation": "users", "arguments": {}}),
                                        ("POST", "/api/download", {"name": "alice", "key_id": "stable-alice"})]:
                self.assertEqual(self.request(method, route, body)[0], 401)
            self.assertEqual(self.request("GET", "/api/download")[0], 404)
            self.assertEqual(self.request("GET", "/etc/passwd")[0], 404)
        export.assert_not_called()

    def test_host_origin_and_fetch_metadata_are_strict(self):
        for headers in ({"Host": "attacker.example"}, {"Host": "localhost:" + str(self.server.server_address[1])},
                        {"Origin": "null"}, {"Origin": "https://attacker.example"}, {"Sec-Fetch-Site": "cross-site"}):
            with self.subTest(headers=headers):
                self.assertEqual(self.request("POST", "/api/login", {"code": self.code}, headers=headers)[0], 403)
        self.assertEqual(self.request("POST", "/api/login", {"code": self.code}, origin=False)[0], 403)
        self.assertEqual(self.request("POST", "/api/login", {"code": self.code}, headers={"Host": "evil", "X-Forwarded-Host": self.server.expected_host})[0], 403)
        self.assertEqual(self.request("OPTIONS", "/api/jobs")[0], 405)

    def test_duplicate_host_headers_rejected(self):
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        try:
            connection.putrequest("GET", "/", skip_host=True)
            connection.putheader("Host", self.server.expected_host)
            connection.putheader("Host", self.server.expected_host)
            connection.endheaders()
            response = connection.getresponse()
            self.assertEqual(response.status, 403)
            response.read()
        finally:
            connection.close()

    def test_login_is_one_time_cookie_flags_and_logout_invalidate_session(self):
        _, headers = self.login()
        self.assertIn("HttpOnly", headers["Set-Cookie"])
        self.assertIn("SameSite=Strict", headers["Set-Cookie"])
        self.assertNotIn("Domain=", headers["Set-Cookie"])
        self.assertEqual(self.server.bootstrap_code, "")
        self.assertEqual(self.request("POST", "/api/login", {"code": self.code})[0], 401)
        self.assertEqual(self.request("GET", "/api/session")[0], 200)
        self.assertEqual(self.request("POST", "/api/logout", {})[0], 200)
        self.assertEqual(self.request("GET", "/api/session")[0], 401)

    def test_login_rate_limit_and_expiry(self):
        for _ in range(5):
            self.assertEqual(self.request("POST", "/api/login", {"code": RAW + KEY})[0], 401)
        status, result, _ = self.request("POST", "/api/login", {"code": self.code})
        self.assertEqual(status, 429)
        self.assertNotIn(RAW, json.dumps(result))
        self.server.app.bootstrap_expires = 0
        self.assertEqual(self.request("POST", "/api/login", {"code": self.code})[0], 401)

    def test_csrf_required_even_with_cookie_and_correct_origin(self):
        self.login()
        with mock.patch.object(self.server.app, "submit") as submit:
            self.assertEqual(self.request("POST", "/api/jobs", {"operation": "users", "arguments": {}}, headers={"X-CGK-CSRF": "wrong"})[0], 403)
            status, _, _ = self.request("POST", "/api/jobs", {"operation": "users", "arguments": {}},
                                         authenticated=False, headers={"Cookie": self.cookie})
            self.assertEqual(status, 403)
        submit.assert_not_called()

    def test_idle_and_absolute_session_expiry(self):
        self.login()
        now = self.server.app.clock()
        self.server.app.session["seen"] = now - web.SESSION_IDLE - 1
        self.assertEqual(self.request("GET", "/api/session")[0], 401)
        self.server.app.session["seen"] = now
        self.server.app.session["created"] = now - web.SESSION_TTL - 1
        self.assertEqual(self.request("GET", "/api/session")[0], 401)

    def test_body_type_size_query_and_duplicate_json_are_rejected(self):
        self.login()
        self.assertEqual(self.request("POST", "/api/jobs", {}, headers={"Content-Type": "text/plain"})[0], 400)
        self.assertEqual(self.request("POST", "/api/jobs", {"padding": "a" * 70000})[0], 400)
        self.assertEqual(self.request("GET", "/?code=" + self.code)[0], 400)
        connection = http.client.HTTPConnection("127.0.0.1", self.server.server_address[1], timeout=5)
        try:
            connection.request("POST", "/api/login", body=b'{"code":"a","code":"b"}', headers={"Origin": self.server.origin,"Content-Type":"application/json"})
            response = connection.getresponse()
            self.assertEqual(response.status, 400)
            response.read()
        finally:
            connection.close()


class BusinessTests(Fixture):
    def setUp(self):
        super().setUp()
        self.login()

    def test_overview_does_not_claim_health_and_only_public_fields_return(self):
        self.summary.return_value = {"runtime_status": "unchecked", "api_key": UPSTREAM, "message": "sample " + KEY}
        result = self.job("overview")
        self.assertEqual(result["state"], "complete")
        self.assertEqual(result["result"]["runtime_status"], "unchecked")
        raw = json.dumps(result)
        self.assertNotIn(UPSTREAM, raw)
        self.assertNotIn(KEY, raw)
        self.assertNotIn(self.cookie, raw)

    def test_user_confirmation_keeps_native_ticket_on_server_and_cannot_replay(self):
        with mock.patch.object(easy_admin, "preview_change", return_value=self.preview), \
                mock.patch.object(easy_admin, "apply_change", return_value={"status": "complete", "user": self.user}) as apply:
            preview = self.job("user_preview", {"name": "alice", "key_id": "stable-alice", "action": "disable"})
            raw = json.dumps(preview)
            self.assertNotIn("private-signature", raw)
            self.assertNotIn("private-snapshot", raw)
            apply.assert_not_called()
            ticket = preview["result"]["confirmation_id"]
            self.assertEqual(self.job("user_apply", {"confirmation_id": ticket})["state"], "complete")
            apply.assert_called_once_with(self.guarded_record, self.preview)
            self.assertNotIn("_expected_toolkit_directory", self.server.app.record)
            repeated = self.job("user_apply", {"confirmation_id": ticket})
            self.assertEqual(repeated["state"], "failed")
            self.assertEqual(repeated["error"]["reason"], "confirmation_expired")

    def test_changed_stable_id_blocks_preview(self):
        with mock.patch.object(easy_admin, "preview_change") as preview:
            result = self.job("user_preview", {"name": "alice", "key_id": "another-id", "action": "disable"})
        self.assertEqual(result["error"]["reason"], "user_changed")
        preview.assert_not_called()

    def test_confirmation_expiry_and_extra_fields_cannot_mutate(self):
        with mock.patch.object(easy_admin, "preview_change", return_value=self.preview), \
                mock.patch.object(easy_admin, "apply_change") as apply:
            preview = self.job("user_preview", {"name": "alice", "key_id": "stable-alice", "action": "disable"})
            ticket = preview["result"]["confirmation_id"]
            invalid = self.job("user_apply", {"confirmation_id": ticket, "action": "rotate"})
            self.assertEqual(invalid["error"]["reason"], "invalid_request")
            self.server.app.tickets[ticket]["expires"] = 0
            expired = self.job("user_apply", {"confirmation_id": ticket})
            self.assertEqual(expired["error"]["reason"], "confirmation_expired")
        apply.assert_not_called()

    def test_new_user_preview_does_not_prepare_and_apply_secret_not_in_results(self):
        self.users.return_value = [self.user]
        plan = {"name": "bob", "operation_id": "a" * 32, "limits": dict(easy_add_user.DEFAULT_LIMITS)}
        with mock.patch.object(easy_add_user, "prepare", return_value=plan) as prepare, \
                mock.patch.object(easy_add_user, "apply", return_value={"status": "completed", "message": "created"}) as apply:
            preview = self.job("new_preview", {"name": "bob", "limits": dict(easy_add_user.DEFAULT_LIMITS)})
            prepare.assert_not_called()
            result = self.job("new_apply", {"confirmation_id": preview["result"]["confirmation_id"], "secrets": {"api_key": UPSTREAM}})
            self.assertEqual(result["state"], "complete")
            prepare.assert_called_once_with(self.guarded_record, "bob", easy_add_user.DEFAULT_LIMITS)
            apply.assert_called_once_with(self.guarded_record, plan, UPSTREAM)
        self.assertNotIn(UPSTREAM, json.dumps(self.server.app.jobs))
        self.assertNotIn(UPSTREAM, json.dumps(self.server.app.tickets))

    def test_resume_uses_only_registered_original_plan_without_secret(self):
        plan = {"name": "bob", "operation_id": "a" * 32, "limits": {**easy_add_user.DEFAULT_LIMITS, "rpm": 7}}
        with mock.patch.object(easy_add_user, "list_operations", return_value=[{"name":"bob","status":"action_required","reason":"user_disabled","plan":plan}]), \
                mock.patch.object(easy_add_user, "needs_credential", return_value=False), \
                mock.patch.object(easy_add_user, "apply", return_value={"status":"action_required","reason":"user_disabled"}) as apply:
            tasks = self.job("new_tasks")["result"]["tasks"]
            preview = self.job("new_resume_preview", {"id": tasks[0]["id"]})["result"]
            self.assertEqual(preview["secret_fields"], [])
            self.job("new_apply", {"confirmation_id": preview["confirmation_id"]})
        apply.assert_called_once_with(self.guarded_record, plan, None)

    def test_unknown_errors_never_copy_text_to_jobs_or_http_output(self):
        with mock.patch.object(easy_admin, "list_users", side_effect=RuntimeError(RAW + KEY)):
            result = self.job("users")
        self.assertEqual(result["state"], "failed")
        self.assertEqual(result["error"]["reason"], "operation_failed")
        self.assertNotIn(RAW, json.dumps(result))
        self.assertNotIn(KEY, json.dumps(result))

    def test_connection_download_is_authenticated_post_and_fresh_export(self):
        target = self.root / "alice.connection.json"
        document = {"schema":1,"kind":"claude-gateway-connection","name":"alice","url":"https://api.example.com","model":"provider/model","key":KEY}
        write_json(target, document)
        with mock.patch.object(easy_admin, "export_connection", return_value=target) as export:
            self.assertEqual(self.request("GET", "/api/download")[0], 404)
            export.assert_not_called()
            status, body, headers = self.request("POST", "/api/download", {"name":"alice","key_id":"stable-alice"})
            self.assertEqual(status, 200)
            self.assertEqual(body["key"], KEY)
            self.assertIn("attachment", headers["Content-Disposition"])
            self.assertIn("no-store", headers["Cache-Control"])
            self.assertEqual(headers["X-CGK-Connection-Scope"], "public_https")
            export.assert_called_once_with(self.guarded_record, "alice")
            document["key"] = "cg_" + "N" * 48
            document["url"] = "http://127.0.0.1:18080"
            write_json(target, document)
            again = self.request("POST", "/api/download", {"name":"alice","key_id":"stable-alice"})
            self.assertEqual(again[1]["key"], document["key"])
            self.assertEqual(again[2]["X-CGK-Connection-Scope"], "local_server_only")
            self.assertEqual(export.call_count, 2)
        self.assertNotIn(KEY, json.dumps(self.server.app.jobs))

    def test_download_rejects_unmanaged_user_and_unsafe_private_file(self):
        target = self.root / "unsafe.connection.json"
        target.write_text(KEY)
        target.chmod(0o644)
        with mock.patch.object(easy_admin, "export_connection", return_value=target) as export:
            result = self.request("POST", "/api/download", {"name":"alice","key_id":"foreign-id"})
            self.assertNotEqual(result[0], 200)
            export.assert_not_called()
            result = self.request("POST", "/api/download", {"name":"alice","key_id":"stable-alice"})
            self.assertNotEqual(result[0], 200)
            self.assertNotIn(KEY, json.dumps(result[1]))

    def test_tasks_are_serialized_and_queue_is_bounded(self):
        started, release = threading.Event(), threading.Event()
        def blocking(operation, args, session):
            started.set()
            release.wait(3)
            return {"status":"complete"}
        self.addCleanup(release.set)
        session = self.server.app.session["id"]
        with mock.patch.object(self.server.app, "_dispatch", side_effect=blocking) as dispatch:
            for _ in range(web.QUEUE_LIMIT):
                self.server.app.submit(session, "users", {})
            self.assertTrue(started.wait(1))
            self.assertEqual(dispatch.call_count, 1)
            with self.assertRaises(web.WebAdminError) as error:
                self.server.app.submit(session, "users", {})
            self.assertEqual(error.exception.reason, "busy")
            release.set()
            deadline = time.monotonic()+3
            while time.monotonic()<deadline and dispatch.call_count<web.QUEUE_LIMIT:
                time.sleep(.01)
            self.assertEqual(dispatch.call_count, web.QUEUE_LIMIT)

    def test_extension_preview_apply_secrets_are_separate_and_ticket_stays_private(self):
        seen = []
        def preview(record, values, private):
            seen.append(("preview", values.copy(), private.copy()))
            return {"summary":{"message":"恢复该备份"},"ticket":{"private_ticket":"preserved"}}
        def apply(record, ticket, private):
            seen.append(("apply", ticket.copy(), private.copy()))
            return {"status":"complete","message":"完成"}
        self.server.app.extensions["backup"] = {"title":"备份","status":lambda record:{"status":"ready"},"actions":{"restore":{
            "label":"恢复","fields":[{"name":"id","label":"备份","type":"select","options":[{"value":"known-backup","label":"备份一"}]}],
            "preview_secret_fields":[{"name":"passphrase","label":"密码","type":"password","required":True}],
            "secret_fields":[{"name":"passphrase","label":"再次输入密码","type":"password","required":True}],
            "preview":preview,"apply":apply}}}
        result=self.job("extension_preview",{"extension":"backup","action":"restore","values":{"id":"known-backup"},"secrets":{"passphrase":"TEST_PRIVATE_PASSWORD"}})
        ticket=result["result"]["confirmation_id"]
        self.assertNotIn("preserved",json.dumps(result))
        self.job("extension_apply",{"confirmation_id":ticket,"secrets":{"passphrase":"TEST_PRIVATE_PASSWORD"}})
        self.assertEqual(seen[0][1],{"id":"known-backup"})
        self.assertEqual(seen[1][1],{"private_ticket":"preserved"})
        self.assertEqual(seen[1][2],{"passphrase":"TEST_PRIVATE_PASSWORD"})
        self.assertNotIn("TEST_PRIVATE_PASSWORD",json.dumps(self.server.app.jobs))
        self.assertNotIn("TEST_PRIVATE_PASSWORD",json.dumps(self.server.app.tickets))

    def test_extension_fields_and_download_ids_are_not_arbitrary_paths(self):
        preview=mock.Mock(return_value={"summary":{},"ticket":{}})
        download=mock.Mock()
        self.server.app.extensions["backup"]={"status":lambda record:{},"download":download,"actions":{"restore":{
            "fields":[{"name":"id","type":"select","options":[{"value":"known","label":"known"}]}],
            "preview":preview,"apply":mock.Mock()}}}
        result=self.job("extension_preview",{"extension":"backup","action":"restore","values":{"id":"/etc/passwd"}})
        self.assertEqual(result["error"]["reason"],"invalid_request")
        preview.assert_not_called()
        for value in ("../etc/passwd","..","/etc/passwd"):
            self.assertNotEqual(self.request("POST","/api/extension-download",{"extension":"backup","id":value})[0],200)
        download.assert_not_called()

    def test_registered_encrypted_backup_streams_and_rejects_links(self):
        target=self.root/"backup-one.gpg"
        expected=b"encrypted-fixture"*100000
        write_private(target,expected)
        callback=mock.Mock(return_value=target)
        self.server.app.extensions["backup"]={"status":lambda record:{},"actions":{},"download":callback}
        status,body,headers=self.request("POST","/api/extension-download",{"extension":"backup","id":"known"})
        self.assertEqual(status,200)
        self.assertEqual(body,expected)
        self.assertEqual(int(headers["Content-Length"]),len(expected))
        self.assertIn("backup-one.gpg",headers["Content-Disposition"])
        callback.assert_called_once_with(self.record,"known")
        link=self.root/"link.gpg"
        link.symlink_to(target)
        callback.return_value=link
        self.assertNotEqual(self.request("POST","/api/extension-download",{"extension":"backup","id":"known"})[0],200)
        private=self.root/"other-private.txt"
        write_private(private,b"MUST_NOT_DOWNLOAD")
        callback.return_value=private
        result=self.request("POST","/api/extension-download",{"extension":"backup","id":"known"})
        self.assertNotEqual(result[0],200)
        self.assertNotIn("MUST_NOT_DOWNLOAD",json.dumps(result[1]))

    def test_signed_switch_requires_restart_before_any_further_mutations(self):
        self.server.app.extensions["release"]={"status":lambda record:{},"actions":{"apply":{
            "preview":lambda record,values,private:{"summary":{},"ticket":{}},
            "apply":lambda record,ticket,private:{"status":"complete","restart_required":True}}}}
        result=self.job("extension_preview",{"extension":"release","action":"apply","values":{}})
        result=self.job("extension_apply",{"confirmation_id":result["result"]["confirmation_id"]})
        self.assertTrue(result["result"]["restart_required"])
        with mock.patch.object(easy_admin,"preview_change") as preview:
            result=self.job("user_preview",{"name":"alice","key_id":"stable-alice","action":"disable"})
        self.assertEqual(result["error"]["reason"],"restart_required")
        preview.assert_not_called()
        self.assertEqual(self.job("users")["state"],"complete")
        self.assertTrue(self.job("overview")["result"]["restart_required"])

    def test_external_program_switch_blocks_old_confirmation_and_key_export(self):
        with mock.patch.object(easy_admin, "preview_change", return_value=self.preview), \
                mock.patch.object(easy_admin, "apply_change") as apply, \
                mock.patch.object(easy_admin, "export_connection") as export:
            # The installed pointer may legitimately differ from the loaded
            # module path when a newer menu has just been prepared.
            preview = self.job("user_preview", {"name": "alice", "key_id": "stable-alice", "action": "disable"})
            self.assertEqual(preview["state"], "complete")
            self.fresh.return_value = {**self.record, "toolkit_directory": str(self.root / "switched-toolkit")}
            status, result, _ = self.request("POST", "/api/job-intents", {"operation": "user_apply"})
            self.assertEqual(status, 400)
            self.assertEqual(result["error"]["reason"], "restart_required")
            self.assertTrue(self.job("overview")["result"]["restart_required"])
            users = self.job("users")
            self.assertEqual(users["state"], "complete")
            self.assertTrue(users["result"]["restart_required"])
            status, result, _ = self.request("POST", "/api/download", {"name": "alice", "key_id": "stable-alice"})
            self.assertEqual(status, 400)
            self.assertEqual(result["error"]["reason"], "restart_required")
            # Reverting the pointer does not revive confirmations in this old
            # process; the administrator must restart it explicitly.
            self.fresh.return_value = self.record
            status, result, _ = self.request("POST", "/api/job-intents", {"operation": "user_apply"})
            self.assertEqual(status, 400)
            self.assertEqual(result["error"]["reason"], "restart_required")
        apply.assert_not_called()
        export.assert_not_called()

    def test_external_program_switch_is_checked_when_queued_apply_starts(self):
        entered, release = threading.Event(), threading.Event()

        def blocking_summary(record):
            entered.set()
            if not release.wait(3):
                raise AssertionError("test failed to release the first job")
            return {"name": "alice", "runtime_status": "unchecked"}

        with mock.patch.object(easy_admin, "preview_change", return_value=self.preview), \
                mock.patch.object(easy_admin, "apply_change") as apply:
            preview = self.job("user_preview", {"name": "alice", "key_id": "stable-alice", "action": "disable"})
            intent_id = self.prepare()
            self.summary.side_effect = blocking_summary
            try:
                status, first, _ = self.request("POST", "/api/jobs", {"operation": "overview", "arguments": {}})
                self.assertEqual(status, 202)
                self.assertTrue(entered.wait(2))
                status, queued, _ = self.request("POST", "/api/jobs", {"operation": "user_apply", "intent_id": intent_id, "arguments": {
                    "confirmation_id": preview["result"]["confirmation_id"]}})
                self.assertEqual(status, 202)
                self.assertEqual(self.request("GET", "/api/jobs/" + queued["job_id"])[1]["state"], "queued")
                self.fresh.return_value = {**self.record, "toolkit_directory": str(self.root / "scheduled-toolkit")}
            finally:
                release.set()
            self.assertEqual(self.wait_job(first["job_id"])["state"], "complete")
            result = self.wait_job(queued["job_id"])
            self.assertEqual(result["error"]["reason"], "restart_required")
        apply.assert_not_called()

    def test_switch_after_dispatch_check_is_rejected_by_real_backend_installer_guard(self):
        # HTTP/session/job handling, the native apply facade, installation JSON,
        # _fresh and installer flock are real. Ticket validation and gateway
        # construction are fixtures so no Docker/native service is contacted.
        gateway_root = self.root / "guarded-gateway"
        gateway_root.mkdir(mode=0o700)
        journal = Journal(Path(str(gateway_root) + ".installer"), "server", str(gateway_root), {
            "schema": 1, "user": "alice", "root": str(gateway_root), "mode": "tunnel",
            "domain": "api.example.com", "network": True, "proxy_group": "PROXY", "route_release_sha": None})
        journal.data["toolkit_directory"] = self.record["toolkit_directory"]
        journal.complete({})
        gateway = mock.Mock()
        before_guard = []

        def context_then_external_switch(selected, *, ready=False):
            checked = self.original_fresh(selected)
            self.assertTrue(ready)
            self.assertEqual(checked["_expected_toolkit_directory"], journal.data["toolkit_directory"])
            self.assertFalse(self.server.app.restart_required)
            before_guard.append(checked)
            # The ordinary dispatch and native context checks have passed.
            # A separate updater commits its switch before the write lock.
            with installation_lock(journal.directory):
                journal.data["toolkit_directory"] = str(self.root / "externally-switched-toolkit")
                journal.save()
            return checked, gateway

        with mock.patch.object(easy_state, "_is_root", return_value=True), \
                mock.patch.object(easy_state.platform, "system", return_value="Linux"), \
                mock.patch.object(easy_admin, "preview_change", return_value=self.preview), \
                mock.patch.object(easy_admin, "_validated_ticket", return_value=self.preview), \
                mock.patch.object(easy_admin, "_context", side_effect=context_then_external_switch), \
                mock.patch.object(easy_admin, "_audit_start") as audit, \
                mock.patch.object(easy_admin.multiuser, "Manager") as manager:
            record = easy_state.read_installation(journal.directory)
            self.server.app.record = record
            self.fresh.side_effect = self.original_fresh
            preview = self.job("user_preview", {"name": "alice", "key_id": "stable-alice", "action": "disable"})
            self.assertEqual(preview["state"], "complete")
            result = self.job("user_apply", {"confirmation_id": preview["result"]["confirmation_id"]})
            self.assertEqual(result["state"], "failed")
            self.assertEqual(result["error"]["reason"], "restart_required")
            self.assertEqual(result["error"]["message"], web.MESSAGES["restart_required"])
            self.assertTrue(self.server.app.restart_required)
            self.assertEqual(len(before_guard), 1)
            self.assertNotIn("_expected_toolkit_directory", record)
            self.assertNotIn("_expected_toolkit_directory", json.loads(journal.file.read_text()))
            # A read-only call retains the ordinary record and remains usable.
            self.users.reset_mock()
            users = self.job("users")
            self.assertEqual(users["state"], "complete")
            self.assertTrue(users["result"]["restart_required"])
            self.users.assert_called_once_with(record)
        gateway.lock.assert_not_called()
        manager.assert_not_called()
        audit.assert_not_called()


class JobRecoveryTests(Fixture):
    """Real HTTP admission, dropped replies and cancellation races; no services."""

    def setUp(self):
        super().setUp()
        self.login()

    def test_history_is_session_owned_and_never_contains_submitted_secrets(self):
        job_id = self.prepare("new_apply")
        private = {"confirmation_id": "PRIVATE_CONFIRMATION", "secrets": {"api_key": UPSTREAM}}
        with mock.patch.object(self.server.app, "_dispatch", return_value={"status": "complete", "api_key": UPSTREAM}):
            status, result, _ = self.request("POST", "/api/jobs", {"operation": "new_apply", "intent_id": job_id,
                                                                     "arguments": private})
            self.assertEqual(status, 202)
            self.assertEqual(result["job_id"], job_id)
            self.wait_job(job_id)
        with self.server.app.guard:
            foreign = self.server.app._new_job("a-different-session", "user_apply", state="prepared")
        status, history, headers = self.request("GET", "/api/jobs")
        self.assertEqual(status, 200)
        self.assertIn("no-store", headers["Cache-Control"])
        self.assertEqual(history["scope"], "current_session")
        self.assertEqual([row["id"] for row in history["jobs"]], [job_id])
        row = history["jobs"][0]
        self.assertEqual(row["operation"], "new_apply")
        self.assertTrue(row["mutating"])
        self.assertEqual(row["state"], "complete")
        for forbidden in ("arguments", "result", "owner", "secrets", "confirmation_id"):
            self.assertNotIn(forbidden, row)
        serialized = json.dumps(history) + json.dumps(self.server.app.jobs)
        self.assertNotIn(UPSTREAM, serialized)
        self.assertNotIn("PRIVATE_CONFIRMATION", serialized)
        self.assertEqual(self.request("GET", "/api/jobs/" + foreign["id"])[0], 404)
        self.assertEqual(self.request("POST", "/api/job-intents/" + foreign["id"] + "/cancel", {})[0], 404)
        self.assertEqual(foreign["state"], "prepared")
        self.assertEqual(self.request("GET", "/api/jobs", headers={"Cookie": "cgk_admin=" + "z" * 32})[0], 401)

    def test_preparation_and_cancel_require_csrf_and_history_keeps_origin_guard(self):
        self.assertEqual(self.request("POST", "/api/job-intents", {"operation": "user_apply"},
                                      headers={"X-CGK-CSRF": "wrong"})[0], 403)
        self.assertEqual(self.request("POST", "/api/job-intents", {"operation": "user_apply"}, origin=False)[0], 403)
        self.assertEqual(self.request("POST", "/api/job-intents", {"operation": UPSTREAM})[0], 400)
        self.assertEqual(self.request("POST", "/api/job-intents", {"operation": "users"})[0], 400)
        job_id = self.prepare()
        self.assertEqual(self.request("POST", "/api/job-intents/" + job_id + "/cancel", {},
                                      headers={"X-CGK-CSRF": "wrong"})[0], 403)
        self.assertEqual(self.server.app.jobs[job_id]["state"], "prepared")
        for headers in ({"Origin": "https://other.example"}, {"Sec-Fetch-Site": "cross-site"}, {"Host": "other.example"}):
            self.assertEqual(self.request("GET", "/api/jobs", headers=headers)[0], 403)

    def test_missing_canceled_expired_or_wrong_operation_receipt_cannot_execute(self):
        with mock.patch.object(self.server.app, "_dispatch") as dispatch:
            body = {"operation": "user_apply", "arguments": {"confirmation_id": "fixture"}}
            self.assertEqual(self.request("POST", "/api/jobs", body)[0], 400)
            job_id = self.prepare()
            mismatch = {**body, "operation": "new_apply", "intent_id": job_id}
            self.assertEqual(self.request("POST", "/api/jobs", mismatch)[0], 400)
            self.assertEqual(self.server.app.jobs[job_id]["state"], "prepared")
            status, canceled, _ = self.request("POST", "/api/job-intents/" + job_id + "/cancel", {})
            self.assertEqual(status, 200)
            self.assertTrue(canceled["canceled"])
            status, result, _ = self.request("POST", "/api/jobs", {**body, "intent_id": job_id})
            self.assertEqual(status, 400)
            self.assertEqual(result["error"]["reason"], "submission_closed")
            expired = self.prepare()
            now = self.server.app.clock()
            with mock.patch.object(self.server.app, "clock", return_value=now + web.CONFIRM_TTL + 1):
                self.assertEqual(self.request("GET", "/api/jobs/" + expired)[1]["state"], "expired")
                self.assertEqual(self.request("POST", "/api/jobs", {**body, "intent_id": expired})[0], 400)
        dispatch.assert_not_called()

    def test_prepared_records_and_finished_history_are_bounded(self):
        ids = [self.prepare() for _ in range(web.JOB_LIMIT)]
        self.assertEqual(self.request("POST", "/api/job-intents", {"operation": "user_apply"})[0], 429)
        self.assertEqual(len(self.request("GET", "/api/jobs")[1]["jobs"]), web.JOB_LIMIT)
        self.request("POST", "/api/job-intents/" + ids[0] + "/cancel", {})
        newest = self.prepare()
        retained = self.request("GET", "/api/jobs")[1]["jobs"]
        self.assertEqual(len(retained), web.JOB_LIMIT)
        self.assertIn(newest, {row["id"] for row in retained})
        self.assertNotIn(ids[0], {row["id"] for row in retained})

    def test_finished_record_expires_without_claiming_that_work_did_not_run(self):
        result = self.job("overview")
        now = self.server.app.clock()
        with mock.patch.object(self.server.app, "clock", return_value=now + web.JOB_TTL + 1):
            self.assertEqual(self.request("GET", "/api/jobs")[1]["jobs"], [])
            self.assertEqual(self.request("GET", "/api/jobs/" + result["id"])[0], 404)

    def test_lost_execution_response_is_found_by_original_id_among_other_tasks(self):
        entered, release = threading.Event(), threading.Event()
        original_send = web._Handler._send
        job_id = self.prepare()

        def operation(operation, arguments, session):
            if operation == "user_apply":
                entered.set()
                if not release.wait(4):
                    raise AssertionError("fixture was not released")
                return {"status": "complete", "marker": "original-operation"}
            return {"marker": "another-tab"}

        def drop_reply(handler, status, content, **kwargs):
            if status == 202 and isinstance(content, dict) and content.get("job_id") == job_id:
                handler.close_connection = True
                return
            return original_send(handler, status, content, **kwargs)

        with mock.patch.object(self.server.app, "_dispatch", side_effect=operation) as dispatch, \
                mock.patch.object(web._Handler, "_send", new=drop_reply):
            try:
                with self.assertRaises(http.client.RemoteDisconnected):
                    self.request("POST", "/api/jobs", {"operation": "user_apply", "intent_id": job_id,
                                                          "arguments": {"confirmation_id": "original-ticket"}})
                self.assertTrue(entered.wait(1))
                status, other, _ = self.request("POST", "/api/jobs", {"operation": "users", "arguments": {}})
                self.assertEqual(status, 202)
                other_intent = self.prepare("extension_apply")
                history = self.request("GET", "/api/jobs")[1]["jobs"]
                self.assertNotEqual(history[0]["id"], job_id)
                self.assertEqual(next(row for row in history if row["id"] == job_id)["state"], "running")
                self.assertEqual(next(row for row in history if row["id"] == other_intent)["state"], "prepared")
                self.assertEqual(self.request("POST", "/api/job-intents/" + job_id + "/cancel", {})[1]["canceled"], False)
            finally:
                release.set()
            final = self.wait_job(job_id)
            self.assertEqual(final["result"]["marker"], "original-operation")
            self.assertEqual(self.wait_job(other["job_id"])["result"]["marker"], "another-tab")
            status, error, _ = self.request("POST", "/api/jobs", {"operation": "user_apply", "intent_id": job_id,
                                                                    "arguments": {"confirmation_id": "another-ticket"}})
            self.assertEqual(status, 400)
            self.assertEqual(error["error"]["reason"], "submission_closed")
        self.assertEqual(sum(call.args[0] == "user_apply" for call in dispatch.call_args_list), 1)

    def test_cancel_and_accept_are_atomic_under_concurrent_http_requests(self):
        job_id = self.prepare()
        ready = threading.Barrier(2)

        def submit():
            ready.wait(timeout=2)
            return self.request("POST", "/api/jobs", {"operation": "user_apply", "intent_id": job_id,
                                                         "arguments": {"confirmation_id": "fixture"}})

        def cancel():
            ready.wait(timeout=2)
            return self.request("POST", "/api/job-intents/" + job_id + "/cancel", {})

        with mock.patch.object(self.server.app, "_dispatch", return_value={"status": "complete"}) as dispatch:
            with ThreadPoolExecutor(max_workers=2) as callers:
                sent, canceled = callers.submit(submit), callers.submit(cancel)
                accepted_result, cancel_result = sent.result(timeout=4), canceled.result(timeout=4)
            self.assertEqual(cancel_result[0], 200)
            if cancel_result[1]["canceled"]:
                self.assertEqual(accepted_result[0], 400)
                self.assertEqual(self.request("GET", "/api/jobs/" + job_id)[1]["state"], "canceled")
                dispatch.assert_not_called()
            else:
                self.assertEqual(accepted_result[0], 202)
                self.assertEqual(self.wait_job(job_id)["state"], "complete")
                dispatch.assert_called_once()

    def test_restart_barrier_blocks_execution_but_allows_history_and_unsubmitted_cancel(self):
        job_id = self.prepare()
        self.server.app.restart_required = True
        with mock.patch.object(self.server.app, "_dispatch") as dispatch:
            self.assertEqual(self.request("POST", "/api/job-intents", {"operation": "user_apply"})[1]["error"]["reason"], "restart_required")
            self.assertEqual(self.request("POST", "/api/jobs", {"operation": "user_apply", "intent_id": job_id,
                                                                  "arguments": {"confirmation_id": "fixture"}})[1]["error"]["reason"], "restart_required")
            history = self.request("GET", "/api/jobs")[1]
            self.assertTrue(history["restart_required"])
            self.assertEqual(history["jobs"][0]["id"], job_id)
            canceled = self.request("POST", "/api/job-intents/" + job_id + "/cancel", {})[1]
            self.assertTrue(canceled["canceled"])
            self.assertTrue(canceled["restart_required"])
        dispatch.assert_not_called()


if __name__ == "__main__":
    unittest.main()
